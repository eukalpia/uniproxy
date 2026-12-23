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
