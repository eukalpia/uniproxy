//! `tracing` in the running binary: what is queued goes out when the process is stopped.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use crate::support::{connect, free_port, start_on_one, write_config};

/// Reads one message with a `content-length`, or a head without one.
fn message(s: &mut TcpStream) -> Option<Vec<u8>> {
    let mut got = Vec::new();
    let mut piece = [0u8; 4096];
    loop {
        if let Some(at) = got.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&got[..at]).to_ascii_lowercase();
            let length: usize = head.lines().find_map(|l| l.strip_prefix("content-length: ")).map_or(0, |n| n.parse().unwrap());
            if got.len() >= at + 4 + length {
                return Some(got);
            }
        }
        match s.read(&mut piece) {
            Ok(0) | Err(_) => return None,
            Ok(n) => got.extend_from_slice(&piece[..n]),
        }
    }
}

/// A server that answers every request with `answer` and tells what it got.
fn server(answer: &'static [u8]) -> (u16, mpsc::Receiver<Vec<u8>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            let tx = tx.clone();
            std::thread::spawn(move || {
                while let Some(got) = message(&mut s) {
                    let _ = tx.send(got);
                    if s.write_all(answer).is_err() {
                        return;
                    }
                }
            });
        }
    });
    (port, rx)
}

#[test]
fn a_stop_sends_the_spans_that_wait() {
    let (backend, _requests) = server(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok");
    let (collector, exports) = server(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n");
    let port = free_port();
    let config = write_config(
        "traced-stop",
        &format!("listen: {{http: \"127.0.0.1:{port}\", https: off}}\ntracing: {{ endpoint: \"http://127.0.0.1:{collector}\" }}\nsites:\n  \"*\":\n    tls: off\n    to: [\"127.0.0.1:{backend}\"]\n    health: off\n"),
    );
    let proxy = start_on_one(&config);
    let mut s = connect(port);
    s.write_all(b"GET /marked HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").unwrap();
    let mut said = String::new();
    s.read_to_string(&mut said).unwrap();
    assert!(said.starts_with("HTTP/1.1 200"), "{said}");
    let began = Instant::now();
    // Stops it with SIGTERM, and waits.
    drop(proxy);
    let export = exports.recv_timeout(Duration::from_secs(5)).expect("an export");
    assert!(export.starts_with(b"POST /v1/traces HTTP/1.1\r\n"));
    assert!(export.windows(7).any(|w| w == b"/marked"), "the span of the request");
    assert!(began.elapsed() < Duration::from_secs(5));
}

/// A collector that takes nothing is seen in the metrics.
#[test]
fn the_metrics_say_how_many_spans_were_dropped() {
    let (backend, _requests) = server(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok");
    let (collector, exports) = server(b"HTTP/1.1 503 Busy\r\ncontent-length: 0\r\n\r\n");
    let (port, admin) = (free_port(), free_port());
    let config = write_config(
        "traced-metrics",
        &format!("listen: {{http: \"127.0.0.1:{port}\", https: off, admin: \"127.0.0.1:{admin}\"}}\ntracing: {{ endpoint: \"http://127.0.0.1:{collector}\" }}\nsites:\n  \"*\":\n    tls: off\n    to: [\"127.0.0.1:{backend}\"]\n    health: off\n"),
    );
    let _proxy = start_on_one(&config);
    let get = |port: u16, path: &str| {
        let mut s = connect(port);
        write!(s, "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n").unwrap();
        let mut said = String::new();
        s.read_to_string(&mut said).unwrap();
        said
    };
    assert!(get(port, "/").starts_with("HTTP/1.1 200"));
    exports.recv_timeout(Duration::from_secs(20)).expect("an export");
    let began = Instant::now();
    loop {
        let said = get(admin, "/metrics");
        assert!(said.contains("uniproxy_trace_spans_total{outcome=\"sent\"} 0\n"), "{said}");
        // One of the site, one of the attempt.
        if said.contains("uniproxy_trace_spans_total{outcome=\"dropped\"} 2\n") {
            return;
        }
        assert!(began.elapsed() < Duration::from_secs(20), "{said}");
        std::thread::sleep(Duration::from_millis(50));
    }
}
