//! `tls: on_demand` of the whole program: the first client for a name gets its certificate from the authority of the
//! tests, after the operator's service has said yes.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use uniproxy_quic::Settings;
use uniproxy_rt as rt;

use crate::acme_ca::{Ca, start as start_ca};
use crate::h3c::Client;
use crate::support::master::Master;
use crate::support::tls::{handshake, seen, talk};
use crate::support::{Proc, api, free_port};

const BIN: &str = env!("CARGO_BIN_EXE_uniproxy");
const TOKEN: &str = "0123456789abcdef0123456789abcdef";

/// The operator's service: says yes to every name with `shop` in it, and counts the questions.
struct Panel {
    port: u16,
    asked: Arc<Mutex<HashMap<String, usize>>>,
    /// It answers this instead.
    instead: Arc<Mutex<Option<&'static str>>>,
}

impl Panel {
    fn start() -> Panel {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let (asked, instead) = (Arc::<Mutex<HashMap<String, usize>>>::default(), Arc::<Mutex<Option<&str>>>::default());
        let (names, says) = (asked.clone(), instead.clone());
        std::thread::spawn(move || {
            for mut s in l.incoming().flatten() {
                let mut head = [0; 4096];
                let n = s.read(&mut head).unwrap_or(0);
                let head = String::from_utf8_lossy(&head[..n]).into_owned();
                let name = head.strip_prefix("GET /check?domain=").and_then(|r| r.split(' ').next()).unwrap_or("?").to_owned();
                let status = says.lock().unwrap().unwrap_or(if name.contains("shop") { "200 OK" } else { "404 Not Found" });
                *names.lock().unwrap().entry(name).or_default() += 1;
                let _ = s.write_all(format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes());
            }
        });
        Panel { port, asked, instead }
    }

    fn asked(&self, name: &str) -> usize {
        self.asked.lock().unwrap().get(name).copied().unwrap_or(0)
    }

    fn questions(&self) -> usize {
        self.asked.lock().unwrap().values().sum()
    }
}

/// Answers every request.
fn backend() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            std::thread::spawn(move || {
                let mut head = [0; 4096];
                while s.read(&mut head).is_ok_and(|n| n > 0) {
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                }
            });
        }
    });
    port
}

struct Setup {
    dir: PathBuf,
    config: PathBuf,
    roots: PathBuf,
    ca: Ca,
    panel: Panel,
    https: u16,
    /// Another address for HTTPS, with a site of its own.
    second: u16,
    admin: u16,
    stderr: PathBuf,
}

/// `settings`: more of `tls.on_demand`.
fn setup(tag: &str, settings: &str) -> Setup {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("on-demand-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (http, https, second, admin) = (free_port(), free_port(), free_port(), free_port());
    let roots = dir.join("roots.pem");
    let ca = start_ca(http, &roots, false);
    let (panel, backend) = (Panel::start(), backend());
    let config = dir.join("uniproxy.yaml");
    let text = format!(
        "listen: {{ http: \"127.0.0.1:{http}\", https: \"127.0.0.1:{https}\", http3: on, admin: \"127.0.0.1:{admin}\",\n\
         \x20 more: {{ second: {{ address: \"127.0.0.1:{second}\", tls: true }} }} }}\n\
         api: {{ token: {TOKEN} }}\n\
         log: {{ access: off }}\n\
         run: {{ hard_stop_after: 20s }}\n\
         tls:\n  acme_ca: \"{}\"\n  storage: storage\n  on_demand: {{ ask: \"http://127.0.0.1:{}/check\"{settings} }}\n\
         sites:\n  \"*\":\n    to: \"127.0.0.1:{backend}\"\n    health: off\n    tls: on_demand\n  \"*@second\":\n    to: \"127.0.0.1:{backend}\"\n    health: off\n    tls: on_demand\n",
        ca.url, panel.port
    );
    std::fs::write(&config, text).unwrap();
    let stderr = dir.join("stderr.txt");
    Setup { dir, config, roots, ca, panel, https, second, admin, stderr }
}

impl Setup {
    fn command(&self) -> Command {
        let mut c = Command::new(BIN);
        c.arg("-c").arg(&self.config).args(["--threads", "2"]).env("UNIPROXY_ACME_CA_ROOT", &self.roots).stdout(Stdio::null());
        c
    }

    fn start(&self) -> Proc {
        let said = std::fs::OpenOptions::new().create(true).append(true).open(&self.stderr).unwrap();
        let p = Proc(self.command().stderr(said).spawn().unwrap());
        drop(crate::support::connect(self.https));
        p
    }

    /// The certificate that a client for `name` gets, which is one of the authority's.
    fn seen(&self, name: &str) -> Option<Vec<u8>> {
        let der = seen(self.https, name)?;
        assert!(self.ca.state.lock().unwrap().issued.contains(&der), "{name}: from the authority");
        Some(der)
    }

    fn orders(&self) -> usize {
        self.ca.state.lock().unwrap().orders.len()
    }

    fn status(&self, name: &str) -> Option<Vec<String>> {
        let rows = api(self.admin, TOKEN, "acme status");
        rows.lines().find(|l| l.split('\t').next() == Some(name)).map(|l| l.split('\t').map(str::to_owned).collect())
    }
}

impl Drop for Setup {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("the proxy said:\n{}", std::fs::read_to_string(&self.stderr).unwrap_or_default());
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn wait_for(what: &str, mut ok: impl FnMut() -> bool) {
    let began = Instant::now();
    while !ok() {
        assert!(began.elapsed() < Duration::from_secs(30), "{what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn many_first_clients_get_one_certificate_and_all_protocols_are_served() {
    let s = setup("first", "");
    let _proxy = s.start();
    let shown: Vec<Vec<u8>> = std::thread::scope(|scope| {
        let clients: Vec<_> = (0..40).map(|i| scope.spawn(|| s.seen("shop1.uniproxy-e2e.com")).join().map_err(|_| i)).collect();
        clients.into_iter().map(|c| c.unwrap().expect("a certificate")).collect()
    });
    assert!(shown.iter().all(|c| *c == shown[0]));

    // Really at once, for another name.
    let shown: Vec<Option<Vec<u8>>> = std::thread::scope(|scope| {
        let clients: Vec<_> = (0..40).map(|_| scope.spawn(|| s.seen("Shop2.uniproxy-e2e.com"))).collect();
        clients.into_iter().map(|c| c.join().unwrap()).collect()
    });
    assert!(shown[0].is_some() && shown.iter().all(|c| *c == shown[0]));
    assert_eq!((s.orders(), s.panel.asked("shop1.uniproxy-e2e.com"), s.panel.asked("shop2.uniproxy-e2e.com")), (2, 1, 1));

    let name = "shop1.uniproxy-e2e.com";
    let h1 = handshake(s.https, name, &[b"http/1.1"], None).unwrap();
    let said = talk(h1, &format!("GET / HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n"));
    assert!(said.starts_with("HTTP/1.1 200 "), "{said}");
    let h2 = handshake(s.https, name, &[b"h2"], None).unwrap();
    assert_eq!(h2.conn.alpn_protocol(), Some(&b"h2"[..]));

    // HTTP/3: for a name that is there, and for a new one, whose client waits.
    rt::block_on(async {
        for name in [name, "shop3.uniproxy-e2e.com"] {
            let settings = Settings { handshake_timeout: Duration::from_secs(20), ..Settings::default() };
            let c = Client::connect_with(([127, 0, 0, 1], s.https).into(), name, settings).await.unwrap_or_else(|e| panic!("{name}: {e:?}"));
            let a = c.read(c.send("GET", name, "/", &[], None)).await;
            assert_eq!((a.status, &a.body[..]), (200, &b"ok"[..]), "{name}");
        }
    });
    assert_eq!(s.orders(), 3);
    // Another address has the same certificates, and gets new ones as well.
    assert_eq!(seen(s.second, name), s.seen(name));
    let new = seen(s.second, "shop4.uniproxy-e2e.com");
    assert!(new.is_some() && new == s.seen("shop4.uniproxy-e2e.com") && s.orders() == 4);
    let row = s.status(name).expect("acme status lists it");
    assert_eq!((row[1].as_str(), row[2].as_str()), ("default", "Scheduled"), "{row:?}");
}

/// Strangers can ask for whatever they like.
#[test]
fn a_name_that_is_not_allowed_costs_one_question_and_no_order() {
    let s = setup("refused", "");
    let _proxy = s.start();
    let began = Instant::now();
    for _ in 0..5 {
        assert!(seen(s.https, "stranger.uniproxy-e2e.com").is_none());
    }
    assert!(began.elapsed() < Duration::from_secs(5), "a refusal comes at once: {:?}", began.elapsed());
    assert_eq!(s.panel.asked("stranger.uniproxy-e2e.com"), 1, "it is remembered");
    for name in ["localhost", "shop.local", "127.0.0.1"] {
        assert!(seen(s.https, name).is_none(), "{name}");
    }
    assert_eq!(s.panel.questions(), 1, "nobody is asked about what no authority would take");

    std::thread::scope(|scope| {
        for t in 0..4 {
            let s = &s;
            scope.spawn(move || (0..50).for_each(|i| assert!(seen(s.https, &format!("n{i}-{t}.uniproxy-e2e.com")).is_none())));
        }
    });
    assert_eq!(s.orders(), 0);
    assert!(s.seen("shop.uniproxy-e2e.com").is_some(), "the others get theirs");
}

#[test]
fn without_an_answer_of_the_service_nothing_is_ordered() {
    let s = setup("no-answer", ", refused: 1s");
    let _proxy = s.start();
    for bad in ["500 Oops", "302 Found\r\nLocation: http://127.0.0.1/yes", "204 No Content", "garbage"] {
        *s.panel.instead.lock().unwrap() = Some(bad);
        assert!(seen(s.https, "shop.uniproxy-e2e.com").is_none(), "{bad}");
        std::thread::sleep(Duration::from_millis(1100));
    }
    assert_eq!(s.orders(), 0);
    *s.panel.instead.lock().unwrap() = None;
    assert!(s.seen("shop.uniproxy-e2e.com").is_some());
}

#[test]
fn a_client_waits_for_a_limited_time_and_the_next_one_finds_the_certificate() {
    const NAME: &str = "shop.uniproxy-e2e.com";
    let s = setup("wait", ", wait: 1s");
    let _proxy = s.start();
    s.ca.state.lock().unwrap().hold = true;
    let began = Instant::now();
    assert!(seen(s.https, NAME).is_none());
    assert!((900..5000).contains(&(began.elapsed().as_millis() as u64)), "{:?}", began.elapsed());
    s.ca.state.lock().unwrap().hold = false;
    wait_for("the order goes on without anybody who waits", || s.seen(NAME).is_some());
    assert_eq!(s.orders(), 1);
}

#[test]
fn there_are_no_more_orders_than_allowed() {
    let s = setup("bounds", ", per_hour: 2, names: 100");
    let proxy = s.start();
    let got = |s: &Setup, names: std::ops::Range<u32>| names.filter(|i| seen(s.https, &format!("shop{i}.uniproxy-e2e.com")).is_some()).count();
    assert_eq!(got(&s, 0..5), 2);
    assert_eq!(s.orders(), 2);
    // A restart does not begin a new hour.
    drop(proxy);
    let _proxy = s.start();
    assert_eq!(got(&s, 5..8), 0);
    assert_eq!(got(&s, 0..2), 2, "those that are there are served");
    assert_eq!(s.orders(), 2);
}

#[test]
fn a_certificate_is_found_again_after_a_restart_and_after_a_reload() {
    const NAME: &str = "shop.uniproxy-e2e.com";
    let s = setup("again", ", wait: 60s");
    let proxy = s.start();
    let first = s.seen(NAME).unwrap();
    assert!(s.dir.join("storage/_on_demand").join(NAME).join("current/cert.pem").is_file());
    drop(proxy);
    let proxy = s.start();
    assert_eq!(s.seen(NAME), Some(first.clone()));
    drop(proxy);

    let mut master = Master::run(&mut s.command());
    assert_eq!(s.seen(NAME), Some(first.clone()));
    // The old worker is still at an order when the new one is asked for the same name.
    s.ca.state.lock().unwrap().hold = true;
    let https = s.https;
    let waits = std::thread::spawn(move || seen(https, "shop2.uniproxy-e2e.com"));
    wait_for("the order", || s.orders() == 2);
    master.reload();
    assert_eq!(s.seen(NAME), Some(first), "after the reload as well");
    let also_waits = std::thread::spawn(move || seen(https, "shop2.uniproxy-e2e.com"));
    std::thread::sleep(Duration::from_millis(700));
    s.ca.state.lock().unwrap().hold = false;
    let (old, new) = (waits.join().unwrap(), also_waits.join().unwrap());
    assert!(old.is_some() && old == new, "one certificate for both");
    // (The authority would not find the answer for the first order any more: it is given up.)
    assert_eq!((s.orders(), s.panel.asked(NAME)), (3, 1), "nobody was asked again about the other one");
    master.stop();
}

#[test]
fn one_that_is_used_is_renewed_while_its_name_is_allowed() {
    const NAME: &str = "shop.uniproxy-e2e.com";
    let s = setup("renewed", "");
    let _proxy = s.start();
    let first = s.seen(NAME).unwrap();
    assert!(api(s.admin, TOKEN, &format!("acme renew {NAME}")).contains("Task started"));
    wait_for("another certificate", || s.seen(NAME).is_some_and(|c| c != first));
    assert_eq!((s.orders(), s.panel.asked(NAME)), (2, 2));
    // The customer has gone.
    let second = s.seen(NAME);
    *s.panel.instead.lock().unwrap() = Some("404 Not Found");
    wait_for("the task ends", || s.status(NAME).is_some_and(|row| row[2] == "Scheduled"));
    api(s.admin, TOKEN, &format!("acme renew {NAME}"));
    wait_for("it is not renewed any more", || s.status(NAME).is_some_and(|row| row[2] == "Stopped"));
    assert_eq!((s.orders(), s.seen(NAME)), (2, second), "it is served to its end");
    assert!(api(s.admin, TOKEN, "acme renew stranger.uniproxy-e2e.com").contains("not a certificate with ACME"));
}
