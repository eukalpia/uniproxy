//! HTTP/3 of the whole program: beside HTTPS, over a reload, and after a worker has died.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use uniproxy_quic::{Lost, Settings};
use uniproxy_rt as rt;

use crate::h3c::Client;
use crate::support::{Proc, free_port, start, tls};

const HOST: &str = "a.test";

/// Answers `/slow` when it is told to, and everything else at once.
fn backend() -> (u16, mpsc::Receiver<TcpStream>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let (tells, slow) = mpsc::channel();
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            let mut head = [0; 4096];
            let n = s.read(&mut head).unwrap_or(0);
            if head[..n].starts_with(b"GET /slow ") {
                let _ = tells.send(s);
            } else if n > 0 {
                answer(&mut s);
            }
        }
    });
    (port, slow)
}

/// The next request for `/slow`. (The client is on this thread and must not be held up.)
async fn next(slow: &mpsc::Receiver<TcpStream>) -> TcpStream {
    let since = Instant::now();
    loop {
        if let Ok(s) = slow.try_recv() {
            return s;
        }
        assert!(since.elapsed() < Duration::from_secs(20), "the request does not come");
        rt::sleep(Duration::from_millis(5)).await;
    }
}

fn answer(s: &mut TcpStream) {
    let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
}

struct Proxy {
    config: PathBuf,
    /// Of HTTPS and HTTP/3.
    addr: SocketAddr,
    text: Box<dyn Fn(&str) -> String>,
    process: Proc,
}

/// A proxy whose answers say `version`.
fn proxy(tag: &str, backend: u16) -> Proxy {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("http3-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let pems = tls::leaf(&[HOST]);
    std::fs::write(dir.join("a.pem"), pems.both()).unwrap();
    let (http, https) = (free_port(), free_port());
    let text = move |version: &str| {
        format!(
            "listen: {{ http: \"127.0.0.1:{http}\", https: \"127.0.0.1:{https}\", http3: on }}\n\
             sites:\n  {HOST}:\n    to: \"127.0.0.1:{backend}\"\n    health: off\n    tls: {{ cert: a.pem, key: a.pem }}\n    \
             response_headers: {{ set: {{ x-version: \"{version}\" }} }}\n"
        )
    };
    let config = dir.join("uniproxy.yaml");
    std::fs::write(&config, text("one")).unwrap();
    let process = start(&config);
    drop(crate::support::connect(https));
    Proxy { config, addr: ([127, 0, 0, 1], https).into(), text: Box::new(text), process }
}

impl Proxy {
    fn reload(&self, version: &str) {
        std::fs::write(&self.config, (self.text)(version)).unwrap();
        signal("-HUP", self.process.0.id());
    }

    /// The version that a new client sees.
    async fn version(&self) -> Option<String> {
        let settings = Settings { handshake_timeout: Duration::from_secs(2), ..Settings::default() };
        let c = Client::connect_with(self.addr, HOST, settings).await.ok()?;
        c.read(c.send("GET", HOST, "/", &[], None)).await.header("x-version").map(str::to_owned)
    }

    async fn wait_for(&self, version: &str) {
        let since = Instant::now();
        while self.version().await.as_deref() != Some(version) {
            assert!(since.elapsed() < Duration::from_secs(20), "version {version} does not come");
            rt::sleep(Duration::from_millis(20)).await;
        }
    }
}

fn signal(name: &str, pid: u32) {
    assert!(Command::new("kill").args([name, &pid.to_string()]).status().unwrap().success());
}

#[test]
fn sites_are_served_over_http3_and_https_tells_of_it() {
    let (port, _slow) = backend();
    let p = proxy("sites", port);
    rt::block_on(async {
        let c = Client::connect(p.addr, HOST).await;
        let a = c.read(c.send("GET", HOST, "/", &[], None)).await;
        assert_eq!((a.status, a.header("x-version"), &a.body[..]), (200, Some("one"), &b"ok"[..]));
    });
    let https = tls::handshake(p.addr.port(), HOST, &[b"http/1.1"], None).unwrap();
    let told = tls::talk(https, &format!("GET / HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\r\n"));
    let field = format!("h3=\":{}\"; ma=86400", p.addr.port());
    assert!(told.starts_with("HTTP/1.1 200 ") && told.contains(&field), "{told}");
}

#[test]
fn a_reload_ends_no_request() {
    let (port, slow) = backend();
    let p = proxy("reload", port);
    rt::block_on(async {
        let mut old = Vec::new();
        for version in ["one", "two", "three"] {
            p.wait_for(version).await;
            let c = Client::connect(p.addr, HOST).await;
            let id = c.send("GET", HOST, "/slow", &[], None);
            old.push((version, c, id, next(&slow).await));
            match version {
                "one" => p.reload("two"),
                "two" => p.reload("three"),
                _ => {}
            }
        }
        // Every one of them is with another worker, and all but the last read no socket.
        for (version, c, id, held) in &mut old {
            answer(held);
            let a = c.read(*id).await;
            assert_eq!((a.status, a.header("x-version"), &a.body[..]), (200, Some(&**version), &b"ok"[..]));
        }
    });
}

#[test]
fn clients_of_a_worker_that_died_hear_so() {
    let (port, slow) = backend();
    let p = proxy("crash", port);
    rt::block_on(async {
        p.wait_for("one").await;
        let c = Client::connect(p.addr, HOST).await;
        c.send("GET", HOST, "/slow", &[], None);
        let _held = next(&slow).await;
        let of_master = Command::new("pgrep").args(["-P", &p.process.0.id().to_string()]).output().unwrap().stdout;
        signal("-KILL", String::from_utf8(of_master).unwrap().trim().parse().unwrap());
        p.wait_for("one").await;
        let asked = Instant::now();
        c.send("GET", HOST, "/", &[], None);
        let why = c.lost().await;
        assert!(matches!(why, Lost::Failed(_)), "{why:?}");
        assert!(asked.elapsed() < Duration::from_secs(10), "{:?}", asked.elapsed());
    });
}

/// `listen.http3.early_data`: only then a client hears that it may send something with its first message.
#[test]
fn a_client_of_http3_may_be_early_only_where_the_listener_says_so() {
    let (port, _slow) = backend();
    let p = proxy("early", port);
    let text = (p.text)("1");
    drop(p.process);
    for takes in [true, false] {
        let listen = if takes { "http3: { early_data: true }" } else { "http3: on" };
        std::fs::write(&p.config, text.replace("http3: on", listen)).unwrap();
        let _process = start(&p.config);
        rt::block_on(async {
            let mut tls = (*uniproxy_tls::client_config(uniproxy_tls::RootsChoice::DangerousInsecureSkipVerifyForTestBackends, &[b"h3"]).unwrap()).clone();
            tls.enable_early_data = true;
            let dialer = uniproxy_quic::Dialer::new(false, Settings::default()).unwrap();
            let tls = dialer.tls(std::sync::Arc::new(tls)).unwrap();
            let since = Instant::now();
            let first = loop {
                match dialer.connect(p.addr, HOST, &tls).await {
                    Ok(quic) => break Client::over(quic),
                    Err(e) => assert!(since.elapsed() < Duration::from_secs(15), "{e}"),
                }
            };
            assert_eq!(first.read(first.send("GET", HOST, "/", &[], None)).await.status, 200);
            let quic = dialer.connect_early(p.addr, HOST, &tls).await.unwrap();
            assert_eq!(quic.is_early(), takes);
            let again = Client::over(quic);
            assert_eq!(again.read(again.send("GET", HOST, "/", &[], None)).await.status, 200);
        });
    }
}
