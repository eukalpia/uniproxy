//! `limits.max_header_fields` (HTTP/1.1 and HTTP/2) and `limits.http2.enabled`, from a client's
//! side of the socket.

use crate::support;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use support::*;
use uniproxy_h2conn::Event;
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

/// A request with `n` extra headers, written raw.
fn request_with_headers(n: usize) -> Vec<u8> {
    let mut s = String::from("GET / HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n");
    for i in 0..n {
        s.push_str(&format!("X-H{i}: v\r\n"));
    }
    s.push_str("\r\n");
    s.into_bytes()
}

/// Sends `bytes` and returns the first line of the reply (or what came back before the close).
fn first_line(addr: std::net::SocketAddr, bytes: &[u8]) -> String {
    let mut c = TcpStream::connect(addr).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    c.write_all(bytes).unwrap();
    let mut out = Vec::new();
    let mut buf = [0u8; 1024];
    while out.len() < 1024 {
        match c.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
        }
    }
    String::from_utf8_lossy(&out).lines().next().unwrap_or("").to_string()
}

#[test]
fn a_request_with_more_header_fields_than_allowed_is_refused() {
    rt::block_on(async {
        let b = backend(|_| ok("ok"));
        let cfg = format!("limits:\n  max_header_fields: 5\nsites:\n{}", site("a.test", b.addr));
        let p = proxy(&cfg, HttpOptions::default());
        let (within, beyond) = client(move || (first_line(p, &request_with_headers(2)), first_line(p, &request_with_headers(10)))).await;
        assert!(within.starts_with("HTTP/1.1 200"), "{within}");
        assert!(beyond.starts_with("HTTP/1.1 431"), "{beyond}");
    });
}

/// `limits.max_header_fields` counts in both directions and to servers of either kind.
#[test]
fn as_many_header_fields_as_the_limit_says_come_through() {
    let many = |prefix: &str| (0..200).map(|i| format!("{prefix}{i}: v\r\n")).collect::<String>();
    rt::block_on(async move {
        let h1 = backend(move |_| format!("HTTP/1.1 200 OK\r\ncontent-length: 2\r\n{}\r\nok", many("x-r")).into_bytes());
        let h2 = support::h2s::h2_backend(|c, ev| {
            if let Some(Event::Request { stream, .. }) = ev {
                let names: Vec<String> = (0..200).map(|i| format!("x-r{i}")).collect();
                let fields: Vec<(&str, &str)> = std::iter::once((":status", "200")).chain(names.iter().map(|n| (n.as_str(), "v"))).collect();
                c.head(*stream, &fields, true);
            }
        });
        for (most, status) in [(300, 200), (150, 502)] {
            let cfg = format!(
                "limits:\n  max_header_fields: {most}\nsites:\n  a.test:\n    to: {}\n  b.test:\n    to: \"h2c://{}\"\n",
                h1.addr, h2.addr
            );
            let p = proxy(&cfg, HttpOptions::default());
            for host in ["a.test", "b.test"] {
                let r = client(move || one(p, format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes()).unwrap()).await;
                assert_eq!(r.status, status, "{host}: {}", r.head);
                assert_eq!(r.head.matches("x-r").count(), if status == 200 { 200 } else { 0 }, "{host}");
            }
        }
        let p = proxy(&format!("limits:\n  max_header_fields: 300\nsites:\n  b.test:\n    to: \"h2c://{}\"\n", h2.addr), HttpOptions::default());
        let request = format!("GET / HTTP/1.1\r\nHost: b.test\r\n{}\r\n", many("x-q"));
        let r = client(move || one(p, request.as_bytes()).unwrap()).await;
        assert_eq!(r.status, 200, "{}", r.head);
        let seen = h2.seen.borrow();
        let last = seen.last().unwrap();
        assert!((0..200).all(|i| last.header(&format!("x-q{i}")) == Some("v")));
    });
}

#[test]
fn with_http2_disabled_a_client_that_starts_with_the_preface_gets_no_http2() {
    rt::block_on(async {
        let b = backend(|_| ok("ok"));
        let cfg = format!("limits:\n  http2:\n    enabled: false\nsites:\n{}", site("a.test", b.addr));
        let p = proxy(&cfg, HttpOptions::default());
        let line = client(move || first_line(p, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")).await;
        assert!(!line.starts_with("HTTP/2"), "{line}");
        assert!(line.starts_with("HTTP/1.1 4") || line.starts_with("HTTP/1.1 5"), "{line}");
    });
}

/// The settings that an end sends first, as (identifier, value). `skips`: what comes before them.
fn first_settings(s: &mut TcpStream, skips: usize) -> Vec<(u16, u32)> {
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut head = vec![0; skips + 9];
    s.read_exact(&mut head).unwrap();
    let head = &head[skips..];
    assert_eq!(head[3], 4, "a SETTINGS frame");
    let mut body = vec![0; usize::from(u16::from_be_bytes([head[1], head[2]]))];
    s.read_exact(&mut body).unwrap();
    body.chunks(6).map(|c| (u16::from_be_bytes([c[0], c[1]]), u32::from_be_bytes([c[2], c[3], c[4], c[5]]))).collect()
}

const MAX_STREAMS: u16 = 3;
const MAX_FRAME: u16 = 5;

fn told(p: std::net::SocketAddr, what: u16) -> (Option<u32>, TcpStream) {
    let mut c = TcpStream::connect(p).unwrap();
    c.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0").unwrap();
    (first_settings(&mut c, 0).into_iter().find(|(id, _)| *id == what).map(|(_, v)| v), c)
}

#[test]
fn the_largest_frame_is_told_to_clients_and_to_servers() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let b = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || first_settings(&mut listener.accept().unwrap().0, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".len()));
    rt::block_on(async move {
        let cfg = format!("limits:\n  http2: {{ max_frame_size: 32k }}\n  http2_upstream: {{ max_frame_size: 64k }}\nsites:\n  a.test:\n    to: \"h2c://{b}\"\n");
        let p = proxy(&cfg, HttpOptions::default());
        client(move || {
            assert_eq!(told(p, MAX_FRAME).0, Some(32 << 10));
            assert_eq!(one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n").unwrap().status / 100, 5, "it hangs up");
        })
        .await;
    });
    assert!(server.join().unwrap().contains(&(MAX_FRAME, 64 << 10)));
}

/// `limits.streams_elasticity`: the first clients may have as many requests at once as usual, the later
/// ones fewer, and what one had is given to others when it has left.
#[test]
fn connections_share_the_streams_of_the_process() {
    rt::block_on(async {
        let b = backend(|_| ok("ok"));
        let of = |more: &str| format!("limits:\n  max_connections: 10\n  http2: {{ max_streams: 9 }}\n{more}sites:\n{}", site("a.test", b.addr));
        let usual = proxy(&of(""), HttpOptions::default());
        let p = proxy(&of("  streams_elasticity: 200\n"), HttpOptions::default());
        client(move || {
            assert_eq!([usual; 4].map(|p| told(p, MAX_STREAMS)).map(|t| t.0), [Some(9); 4]);
            let open = [p; 4].map(|p| told(p, MAX_STREAMS));
            assert_eq!(open.each_ref().map(|t| t.0), [Some(9), Some(2), Some(2), Some(1)], "ten beyond the first of each");
            drop(open);
            let started = std::time::Instant::now();
            while told(p, MAX_STREAMS).0 != Some(9) {
                assert!(started.elapsed() < Duration::from_secs(5), "what is over gives its streams back");
                std::thread::sleep(Duration::from_millis(20));
            }
        })
        .await;
    });
}
