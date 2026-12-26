//! `on_marked_down: shutdown-sessions` in HTTP: what becomes of the requests on a server that a
//! check has found dead.

use crate::support;

use std::cell::Cell;
use std::io::Read;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::rc::Rc;
use std::time::{Duration, Instant};

use support::*;
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

/// A server that fails its checks as soon as it has got the request for `/stream` or `/wait`: half
/// of an answer without a length, or no answer at all, and an open connection after it.
fn dying() -> support::Backend {
    let well = Rc::new(Cell::new(true));
    backend(move |s| match s.head.split(' ').nth(1) {
        Some("/up") if well.get() => ok("up"),
        Some("/up") => b"HTTP/1.1 500 Oops\r\nContent-Length: 0\r\n\r\n".to_vec(),
        Some("/stream") => {
            well.set(false);
            // (Only the end of the connection ends it, and the server does not say when that comes.)
            b"HTTP/1.1 200 OK\r\n\r\nhalf".to_vec()
        }
        Some("/wait") => {
            well.set(false);
            b"HTTP/1.1 100 Continue\r\n\r\n".to_vec()
        }
        _ => ok("well"),
    })
}

/// `a` is the server of the site as long as it is up, then `b`.
fn site(a: SocketAddr, b: SocketAddr, options: &str) -> String {
    format!(
        "log:\n  format: \"%HP %ST %ts\"\nsites:\n  a.test:\n    health: {{ path: /up, every: 30ms, fall: 1 }}\n    to:\n      - {{ addr: \"{a}\", on_marked_down: shutdown-sessions }}\n      - {{ addr: \"{b}\", backup: true }}\n{options}"
    )
}

/// What the client of `path` gets until the proxy closes the connection, and the log line.
fn cut(path: &'static str, options: &str) -> (String, String) {
    let file = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("cut{}-{}.log", path.replace('/', "-"), std::process::id()));
    let _ = std::fs::remove_file(&file);
    let logger = uniproxy_log::Logger::try_start(uniproxy_log::Sink::File(file.clone()), uniproxy_log::LogOptions::default()).unwrap();
    let log = logger.handle();
    let answer = rt::block_on(async {
        let (a, b) = (dying(), backend(|_| ok("from b")));
        let svc = service(&site(a.addr, b.addr, options), HttpOptions::default());
        check_servers(&svc);
        let p = front(&svc, Some(log));
        client(move || {
            let mut s = connect(p);
            let started = Instant::now();
            std::io::Write::write_all(&mut s, format!("GET {path} HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n").as_bytes()).unwrap();
            let mut got = Vec::new();
            let _ = s.read_to_end(&mut got);
            assert!(started.elapsed() < Duration::from_secs(3), "the request has to end when the server is down");
            String::from_utf8(got).unwrap()
        })
        .await
    });
    drop(logger);
    let line = std::fs::read_to_string(&file).unwrap();
    let _ = std::fs::remove_file(&file);
    (answer, line)
}

/// The length of such an answer is not known: the client must not take the half for the whole.
#[test]
fn half_an_answer_does_not_look_like_a_whole_one() {
    let (got, line) = cut("/stream", "");
    assert!(got.starts_with("HTTP/1.1 200") && got.contains("half"), "{got}");
    assert!(!got.ends_with("0\r\n\r\n"), "{got}");
    assert_eq!(line, "/stream 200 DD\n");
}

#[test]
fn a_request_without_an_answer_fails_or_is_asked_elsewhere() {
    let (got, line) = cut("/wait", "    retry_on: [conn-failure]\n");
    assert!(got.contains("HTTP/1.1 502"), "{got}");
    assert_eq!(line, "/wait 502 DH\n");
    for options in ["", "    retry_on: [conn-failure, empty-response]\n"] {
        let (got, line) = cut("/wait", options);
        assert!(got.contains("HTTP/1.1 200") && got.ends_with("from b"), "{got}");
        assert_eq!(line, "/wait 200 --\n");
    }
}
