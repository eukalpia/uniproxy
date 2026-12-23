//! Unix sockets: listeners and servers.

use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::support::{BIN, Proc, start, write_config};

/// A name for a socket that nobody has.
fn at(name: &str) -> PathBuf {
    let p = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}.sock", std::process::id()));
    let _ = fs::remove_file(&p);
    p
}

/// A server at `path`; `answer` gets what a client has sent and gives what it is told.
fn serve(path: &Path, answer: impl Fn(&[u8]) -> Vec<u8> + Clone + Send + 'static) {
    let l = UnixListener::bind(path).unwrap();
    std::thread::spawn(move || {
        for mut s in l.incoming().map_while(Result::ok) {
            let answer = answer.clone();
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                while let Ok(n @ 1..) = s.read(&mut buf) {
                    if s.write_all(&answer(&buf[..n])).is_err() {
                        break;
                    }
                }
            });
        }
    });
}

/// A web server that tells the head of the request, and its name.
fn web(path: &Path, name: &'static str) {
    serve(path, move |head| {
        let body = format!("{name}\n{}", String::from_utf8_lossy(head));
        format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{body}", body.len()).into_bytes()
    });
}

/// Connects to a socket that may not be there yet.
fn connect(path: &Path) -> UnixStream {
    let started = Instant::now();
    let s = loop {
        match UnixStream::connect(path) {
            Ok(s) => break s,
            Err(e) => assert!(started.elapsed() < Duration::from_secs(15), "{}: {e}", path.display()),
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s
}

/// The answer to a request that comes after `first`.
fn get(path: &Path, first: &str) -> String {
    let mut s = connect(path);
    s.write_all(format!("{first}GET / HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n").as_bytes()).unwrap();
    let mut said = String::new();
    s.read_to_string(&mut said).unwrap();
    said.to_ascii_lowercase()
}

fn signal(p: &Proc, name: &str) {
    assert!(Command::new("kill").args([name, &p.0.id().to_string()]).status().unwrap().success());
}

fn until(what: &str, done: impl Fn() -> bool) {
    let started = Instant::now();
    while !done() {
        assert!(started.elapsed() < Duration::from_secs(10), "{what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn site(web: &Path, server: &Path) -> String {
    format!(
        "listen: {{ http: {{ address: \"unix:{}\", mode: 600 }} }}\nsites:\n  a.test:\n    to: [\"unix:{}\"]\n    tls: off\n    health: off\n",
        web.display(),
        server.display()
    )
}

#[test]
fn clients_and_servers_meet_through_files_that_go_with_the_listener() {
    let (front, door, one, two, echo) = (at("front"), at("door"), at("one"), at("two"), at("echo"));
    web(&one, "one");
    web(&two, "two");
    serve(&echo, <[u8]>::to_vec);
    let tcp = format!("tcp:\n  - listen: \"unix:{}\"\n    to: [\"unix:{}\"]\n", door.display(), echo.display());
    let config = write_config("unix", &(site(&front, &one) + &tcp));
    let mut p = start(&config);

    let said = get(&front, "");
    assert!(said.starts_with("http/1.1 200") && said.contains("\r\n\r\none\n"), "{said}");
    assert!(said.contains("x-forwarded-proto: http\r\n") && !said.contains("x-forwarded-for"), "{said}");
    let file = fs::metadata(&front).unwrap();
    assert!(file.file_type().is_socket());
    assert_eq!(file.permissions().mode() & 0o777, 0o600);
    assert_eq!(fs::metadata(&door).unwrap().permissions().mode() & 0o777, 0o660);

    let mut s = connect(&door);
    s.write_all(b"hello").unwrap();
    let mut got = [0u8; 5];
    s.read_exact(&mut got).unwrap();
    assert_eq!(&got, b"hello");

    // One listener stays through a reload, the other one goes with its file; who is there stays.
    write_config("unix", &site(&front, &two));
    signal(&p, "-HUP");
    until("the new configuration", || get(&front, "").contains("\r\n\r\ntwo\n"));
    until("the file of the old listener", || !door.exists());
    s.write_all(b"again").unwrap();
    s.read_exact(&mut got).unwrap();
    assert_eq!(&got, b"again");
    drop(s);

    signal(&p, "-TERM");
    assert_eq!(p.0.wait().unwrap().code(), Some(0));
    assert!(!front.exists(), "the file of the socket was left behind");
}

/// What an uniproxy that was killed leaves behind does not keep the next one from starting.
#[test]
fn a_dead_file_is_replaced_and_a_live_one_is_not() {
    let (front, server) = (at("dead"), at("dead-server"));
    web(&server, "server");
    drop(UnixListener::bind(&front).unwrap());
    assert!(front.exists());
    let config = write_config("unix-dead", &site(&front, &server));
    let _p = start(&config);
    until("an answer", || UnixStream::connect(&front).is_ok());
    assert!(get(&front, "").starts_with("http/1.1 200"));

    let second = Command::new(BIN).arg("-c").arg(&config).stderr(Stdio::piped()).output().unwrap();
    let said = String::from_utf8_lossy(&second.stderr);
    assert!(!second.status.success() && said.contains("already listens there"), "{said}");
    assert!(get(&front, "").starts_with("http/1.1 200"), "the first one is still there");
}

/// The proxy in front is on this machine, and says who the client is.
#[test]
fn the_client_is_the_one_of_the_proxy_header() {
    let (front, server) = (at("proxied"), at("proxied-server"));
    web(&server, "server");
    let yaml = site(&front, &server).replace("mode: 600", "proxy_protocol: accept");
    let _p = start(&write_config("unix-proxied", &yaml));
    let said = get(&front, "PROXY TCP4 192.0.2.7 192.0.2.1 4000 443\r\n");
    assert!(said.contains("x-forwarded-for: 192.0.2.7\r\n"), "{said}");
}

/// Without a master the process that serves takes the file away.
#[test]
fn a_process_of_its_own_takes_its_file_away() {
    let (front, server) = (at("alone"), at("alone-server"));
    web(&server, "server");
    let config = write_config("unix-alone", &site(&front, &server));
    let mut p = Proc(Command::new(BIN).arg("-c").arg(&config).args(["--threads", "2", "--no-supervisor"]).spawn().unwrap());
    assert!(get(&front, "").starts_with("http/1.1 200"));
    signal(&p, "-TERM");
    assert_eq!(p.0.wait().unwrap().code(), Some(0));
    assert!(!front.exists(), "the file of the socket was left behind");
}

#[test]
fn a_directory_that_is_not_there_is_named() {
    let config = write_config("unix-nowhere", &site(Path::new("/nonexistent/uniproxy.sock"), Path::new("/run/a.sock")));
    let out = Command::new(BIN).arg("-c").arg(&config).stderr(Stdio::piped()).output().unwrap();
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{said}");
    assert!(said.contains("cannot listen on unix:/nonexistent/uniproxy.sock") && said.contains("no such directory"), "{said}");
}
