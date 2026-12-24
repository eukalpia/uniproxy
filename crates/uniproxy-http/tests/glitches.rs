//! What a peer does against its protocol, and how many requests are on its connection: for the
//! rules and for the log (`fc_glitches`, `fc_nb_streams`, `bc_glitches`, `bc_nb_streams`).

use std::time::Duration;

use uniproxy_h2conn::{ErrorCode, Event};
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

use crate::support;
use support::h2c::Client;
use support::h2s::{H2Backend, h2_backend};
use support::*;

const FACTS: &str = "%[fc_nb_streams] %[fc_glitches] %[bc_nb_streams] %[bc_glitches]";

fn telling(server: &str) -> String {
    format!("    to: \"{server}\"\n    http_response:\n      - 'set-header x-seen \"{FACTS}\"'\n")
}

#[test]
fn with_http1_there_is_one_request_and_nothing_goes_on_after_a_glitch() {
    let (b, _) = counting_backend(Duration::ZERO);
    let seen = log_lines(FACTS, &telling(&b.to_string()), 1, |p| {
        let r = one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
        assert_eq!(r.header("x-seen").as_deref(), Some("1 0 1 0"));
    });
    assert_eq!(seen, ["1 0 1 0"]);
}

#[test]
fn a_client_with_many_requests_is_counted() {
    let (b, _) = counting_backend(Duration::from_millis(100));
    let seen = log_lines("%HP %[fc_nb_streams] %[fc_glitches]", &telling(&b.to_string()), 3, |p| {
        let mut c = Client::connect(p);
        // A field that HTTP/2 does not have.
        let bad = c.send("GET", "a.test", "/bad", &[("connection", "close")], None);
        assert_eq!(c.read(bad).reset, Some(ErrorCode::PROTOCOL_ERROR));
        let open = c.head("POST", "a.test", "/open", &[("content-length", "1")], false);
        let get = c.send("GET", "a.test", "/get", &[], None);
        assert_eq!(c.read(get).header("x-seen"), Some("2 1 1 0"));
        c.data(open, b"x", true);
        assert_eq!(c.read(open).status, 200);
        let last = c.send("GET", "a.test", "/last", &[], None);
        assert_eq!(c.read(last).header("x-seen"), Some("1 1 1 0"));
    });
    // The line of `/open` may be written when `/last` is here already.
    assert_eq!((&*seen[0], &*seen[2]), ("/get 2 1", "/last 1 1"), "{seen:?}");
}

/// A server that answers `/bad` with more than it has announced, and the first other request
/// together with the second.
fn server() -> H2Backend {
    h2_backend(|c, ev| {
        let Some(Event::Request { stream, headers, .. }) = ev else { return };
        thread_local!(static WAITS: std::cell::Cell<Option<u32>> = const { std::cell::Cell::new(None) });
        if headers.iter().any(|(n, v)| n == b":path" && v == b"/bad") {
            c.head(*stream, &[(":status", "200"), ("content-length", "1")], false);
            c.body(*stream, b"more", Some(&[]));
        } else if let Some(first) = WAITS.take() {
            c.answer(*stream, b"second");
            c.answer(first, b"first");
        } else {
            WAITS.set(Some(*stream));
        }
    })
}

#[test]
fn a_server_with_many_requests_is_counted() {
    rt::block_on(async {
        let b = server();
        let p = proxy(&format!("sites:\n  a.test:\n{}", telling(&format!("h2c://{}", b.addr))), HttpOptions::default());
        client(move || {
            let mut bad = connect(p);
            std::io::Write::write_all(&mut bad, b"GET /bad HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
            assert!(read_resp(&mut bad, &mut Vec::new(), false).is_none_or(|r| r.status == 502));
            let first = std::thread::spawn(move || one(p, b"GET /1 HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap());
            std::thread::sleep(Duration::from_millis(100));
            let second = one(p, b"GET /2 HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
            assert_eq!(second.header("x-seen").as_deref(), Some("1 0 2 1"));
            assert_eq!(first.join().unwrap().status, 200);
        })
        .await;
        assert_eq!(b.connections.get(), 1);
    });
}
