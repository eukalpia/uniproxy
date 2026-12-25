//! A protocol switch keeps its own `Connection` field: the options that close the server side of
//! an ordinary request do not turn the upgrade into a close.

use crate::support;

use support::*;
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

/// The `Connection` fields of a raw request head, in order.
fn connection_fields(head: &str) -> Vec<String> {
    head.lines()
        .skip(1)
        .filter_map(|l| {
            let (n, v) = l.split_once(':')?;
            n.trim().eq_ignore_ascii_case("connection").then(|| v.trim().to_ascii_lowercase())
        })
        .collect()
}

#[test]
fn an_upgrade_to_a_server_with_httpclose_says_connection_upgrade_only() {
    rt::block_on(async {
        let b = backend(|_| b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n".to_vec());
        let yaml = format!("sites:\n  a.test:\n    to: [\"{}\"]\n    options:\n      connection: close\n", b.addr);
        let p = proxy(&yaml, HttpOptions::default());
        let r = client(move || {
            one(p, b"GET /ws HTTP/1.1\r\nHost: a.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
        })
        .await;
        assert!(r.is_some_and(|r| r.status == 101));
        let seen = b.seen.borrow();
        assert_eq!(connection_fields(&seen[0].head), vec!["upgrade".to_string()], "{}", seen[0].head);
    });
}

#[test]
fn an_ordinary_request_to_the_same_site_still_says_connection_close() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let yaml = format!("sites:\n  a.test:\n    to: [\"{}\"]\n    options:\n      connection: close\n", b.addr);
        let p = proxy(&yaml, HttpOptions::default());
        let r = client(move || one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap()).await;
        assert_eq!(r.status, 200);
        let seen = b.seen.borrow();
        assert_eq!(connection_fields(&seen[0].head), vec!["close".to_string()], "{}", seen[0].head);
    });
}
