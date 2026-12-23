//! When a connection of a client ends: after an answer that says so, and not because the proxy is
//! slow for a moment.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command};
use std::time::{Duration, Instant};

use crate::support::{BIN, Proc, connect, free_port, write_config};

/// A server that answers every request of every connection.
fn origin() -> std::net::SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let at = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for s in l.incoming().map_while(Result::ok) {
            std::thread::spawn(move || {
                let mut s = s;
                let mut buf = [0u8; 4096];
                while s.read(&mut buf).is_ok_and(|n| n > 0) {
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nhi");
                }
            });
        }
    });
    at
}

/// The head of the answer to a request for `host`; the body is read too.
fn ask(s: &mut TcpStream, host: &str) -> String {
    s.write_all(format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes()).unwrap();
    let mut got = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = s.read(&mut buf).expect("an answer");
        assert!(n > 0, "closed instead of answered: {:?}", String::from_utf8_lossy(&got));
        got.extend_from_slice(&buf[..n]);
        let text = String::from_utf8_lossy(&got);
        let Some((head, body)) = text.split_once("\r\n\r\n") else { continue };
        let length = head.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length: ").map(str::to_string)).and_then(|n| n.parse().ok()).unwrap_or(0);
        if body.len() >= length {
            return format!("{head}\r\n");
        }
    }
}

fn signal(child: &Child, name: &str) {
    assert!(Command::new("kill").args([name, &child.id().to_string()]).status().unwrap().success());
}

/// One process, without a master, so that a signal reaches the event loop itself.
fn proxy(name: &str) -> (Proc, u16) {
    let port = free_port();
    let text = format!("listen: {{ http: \"127.0.0.1:{port}\" }}\nlog: {{ access: off }}\nsites:\n  a.test: {{ to: \"{}\", health: off, tls: off }}\n  own.test:\n    to: \"127.0.0.1:9\"\n    health: off\n    tls: off\n    http_request: [\"return status 200 content-type text/plain string hi\"]\n", origin());
    let child = Command::new(BIN).arg("-c").arg(write_config(name, &text)).args(["--threads", "1", "--no-supervisor"]).spawn().unwrap();
    (Proc(child), port)
}

#[test]
fn a_proxy_that_was_slow_for_a_moment_keeps_its_connections() {
    let (running, port) = proxy("lag");
    let mut s = connect(port);
    assert!(ask(&mut s, "a.test").starts_with("HTTP/1.1 200"));
    // The loop comes late by more than the threshold of `overload::PRESSURE`.
    signal(&running.0, "-STOP");
    std::thread::sleep(Duration::from_millis(300));
    signal(&running.0, "-CONT");
    let until = Instant::now() + Duration::from_millis(700);
    while Instant::now() < until {
        let head = ask(&mut s, "a.test");
        assert!(head.starts_with("HTTP/1.1 200") && !head.contains("connection: close"), "{head}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn the_last_answer_before_a_stop_says_that_the_connection_ends() {
    let (mut running, port) = proxy("last-answer");
    let (mut served, mut answered) = (connect(port), connect(port));
    assert!(!ask(&mut served, "a.test").contains("connection: close"));
    assert!(!ask(&mut answered, "own.test").contains("connection: close"));
    signal(&running.0, "-TERM");
    // It stops once nobody can connect any more.
    let started = Instant::now();
    while TcpStream::connect(("127.0.0.1", port)).is_ok() {
        assert!(started.elapsed() < Duration::from_secs(10), "still listening");
        std::thread::sleep(Duration::from_millis(10));
    }
    for (s, host) in [(&mut served, "a.test"), (&mut answered, "own.test")] {
        let head = ask(s, host);
        assert!(head.contains("connection: close\r\n"), "{head}");
        assert_eq!(s.read(&mut [0u8; 1]).unwrap(), 0, "the connection is still open");
    }
    // Nobody is left: it does not wait for the rest of its grace period.
    let status = running.0.wait().unwrap();
    assert_eq!(status.code(), Some(0));
    assert!(started.elapsed() < Duration::from_secs(15));
}
