//! `http-after-response` runs on every response that goes out: a cache hit gets it too, and the
//! cache keeps the response from before it, as HAProxy's `cache-store` does.

use std::io::Write;

use crate::support;

use support::*;
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

fn cached(b: std::net::SocketAddr, rules: &str) -> String {
    format!("sites:\n  a.test:\n    to: [\"{b}\"]\n    cache: {{ size: 4m }}\n    http_after_response:\n{rules}")
}

/// A response that a cache keeps for a minute.
fn fresh() -> Vec<u8> {
    b"HTTP/1.1 200 OK\r\ncache-control: max-age=60\r\ncontent-length: 11\r\n\r\ncached body".to_vec()
}

fn get(p: std::net::SocketAddr, extra: &str) -> Resp {
    one(p, format!("GET /a HTTP/1.1\r\nHost: a.test\r\n{extra}\r\n").as_bytes()).unwrap()
}

#[test]
fn a_cache_hit_gets_the_after_response_rules() {
    rt::block_on(async {
        let b = backend(|_| fresh());
        let p = proxy(&cached(b.addr, "      - \"set-header X-After yes\"\n"), HttpOptions::default());
        let (miss, hit) = client(move || {
            let miss = get(p, "");
            let hit = get(p, "");
            (miss, hit)
        })
        .await;
        assert_eq!(b.seen.borrow().len(), 1, "the second request is a hit");
        assert_eq!(miss.header("x-after").as_deref(), Some("yes"));
        assert!(hit.header("age").is_some(), "{}", hit.head);
        assert_eq!(hit.header("x-after").as_deref(), Some("yes"), "{}", hit.head);
    });
}

/// A status without a body, set after the body was to be compressed: neither the body goes out nor a
/// part of its encoding, and nothing is stored under a status that the server did not give.
#[test]
fn a_rule_that_takes_the_body_away_ends_its_compression() {
    rt::block_on(async {
        let b = backend(|_| {
            let body = "text ".repeat(1000);
            format!("HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncache-control: max-age=60\r\ncontent-length: {}\r\n\r\n{body}", body.len()).into_bytes()
        });
        let yaml = cached(b.addr, "      - \"set-status 204 if { req.hdr(x-mark) -m found }\"\n");
        let p = proxy(&format!("{yaml}    compress: on\n"), HttpOptions::default());
        let (none, whole) = client(move || {
            let (mut s, mut pending) = (connect(p), Vec::new());
            let ask = |mark: &str| format!("GET /a HTTP/1.1\r\nHost: a.test\r\naccept-encoding: gzip\r\n{mark}\r\n");
            s.write_all(ask("x-mark: 1\r\n").as_bytes()).unwrap();
            let none = read_resp(&mut s, &mut pending, false).unwrap();
            assert!(pending.is_empty(), "nothing comes behind an answer without a body");
            (none, one(p, ask("").as_bytes()).unwrap())
        })
        .await;
        assert_eq!((none.status, none.body.len(), none.header("transfer-encoding")), (204, 0, None), "{}", none.head);
        assert_eq!((whole.status, whole.header("content-encoding").as_deref()), (200, Some("gzip")), "{}", whole.head);
        assert_eq!(b.seen.borrow().len(), 2, "the answer without a body was not stored");
    });
}

#[test]
fn the_cache_keeps_the_response_from_before_the_after_response_rules() {
    rt::block_on(async {
        let b = backend(|_| fresh());
        let p = proxy(&cached(b.addr, "      - \"set-header X-Seen yes if { req.hdr(x-mark) -m found }\"\n"), HttpOptions::default());
        let (first, second) = client(move || {
            let first = get(p, "X-Mark: 1\r\n");
            let second = get(p, "");
            (first, second)
        })
        .await;
        assert_eq!(b.seen.borrow().len(), 1, "the second request is a hit");
        assert_eq!(first.header("x-seen").as_deref(), Some("yes"));
        assert_eq!(second.header("x-seen"), None, "the rule of the first request must not be stored: {}", second.head);
    });
}

/// An answer without a body says how long the body would be, or nothing: never that it is empty.
#[test]
fn a_copy_without_its_body_keeps_its_length() {
    rt::block_on(async {
        let b = backend(|_| b"HTTP/1.1 200 OK\r\ncache-control: max-age=60\r\netag: \"v1\"\r\ncontent-length: 11\r\n\r\ncached body".to_vec());
        for rules in ["", "    http_after_response:\n      - \"set-header X-After yes\"\n"] {
            let p = proxy(&format!("sites:\n  a.test:\n    to: [\"{}\"]\n    cache: {{ size: 4m }}\n{rules}", b.addr), HttpOptions::default());
            client(move || {
                assert_eq!(get(p, "").body, b"cached body");
                let (mut s, mut pending) = (connect(p), Vec::new());
                let mut ask = |line: &str, more: &str| {
                    write!(s, "{line} HTTP/1.1\r\nHost: a.test\r\n{more}\r\n").unwrap();
                    let r = read_resp(&mut s, &mut pending, line.starts_with("HEAD")).unwrap();
                    assert!(pending.is_empty());
                    r
                };
                let head = ask("HEAD /a", "");
                assert!(head.header("age").is_some(), "a hit: {}", head.head);
                assert_eq!((head.status, head.header("content-length").as_deref()), (200, Some("11")), "{}", head.head);
                let same = ask("GET /a", "If-None-Match: \"v1\"\r\n");
                assert_eq!(same.status, 304);
                assert!(same.header("content-length").is_none_or(|n| n == "11"), "{}", same.head);
                assert_eq!(ask("GET /a", "").body, b"cached body", "the connection goes on");

                let mut c = support::h2c::Client::connect(p);
                let of = |c: &mut support::h2c::Client, method, more: &[(&str, &str)]| {
                    let s = c.send(method, "a.test", "/a", more, None);
                    c.read(s)
                };
                let head = of(&mut c, "HEAD", &[]);
                assert_eq!((head.status, head.header("content-length")), (200, Some("11")));
                let same = of(&mut c, "GET", &[("if-none-match", "\"v1\"")]);
                assert!(same.status == 304 && same.header("content-length").is_none_or(|n| n == "11"), "{same:?}");
            })
            .await;
        }
    });
}

/// A rule that gives a copy without a body another status must not promise one.
#[test]
fn a_rule_that_changes_a_304_leaves_no_promise_of_a_body() {
    rt::block_on(async {
        let b = backend(|_| b"HTTP/1.1 200 OK\r\ncache-control: max-age=60\r\netag: \"v1\"\r\ncontent-length: 11\r\n\r\ncached body".to_vec());
        let p = proxy(&cached(b.addr, "      - \"set-status 200 if { status 304 }\"\n"), HttpOptions::default());
        client(move || {
            get(p, "");
            let r = get(p, "If-None-Match: \"v1\"\r\n");
            assert_eq!((r.status, r.body.len(), r.header("content-length").as_deref()), (200, 0, Some("0")), "{}", r.head);
        })
        .await;
    });
}

/// Nor does a 304 that the proxy gives by itself speak of an empty body.
#[test]
fn a_304_of_a_rule_has_no_length() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        for more in ["", "    http_after_response:\n      - \"set-header X-After yes\"\n"] {
            let p = proxy(&format!("sites:\n  a.test:\n    to: [\"{}\"]\n    http_request: [\"return status 304 hdr etag v1\"]\n{more}", b.addr), HttpOptions::default());
            let r = client(move || one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap()).await;
            assert_eq!((r.status, r.header("etag").as_deref(), r.header("content-length")), (304, Some("v1"), None), "{}", r.head);
        }
    });
}
