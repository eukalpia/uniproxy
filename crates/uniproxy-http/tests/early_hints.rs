//! `early-hint`: the 103 responses that rules send before the answer, to a client of HTTP/1.1
//! or later.

use crate::support;

use std::io::Write;

use support::front3::front3;
use support::h2c::Client;
use support::h3c::Client as H3Client;
use support::*;
use uniproxy_http::HttpOptions;
use uniproxy_quic::Settings;
use uniproxy_rt as rt;

const HINTS: &str = "    http_request:\n      - 'early-hint Link \"</s.css>; rel=preload\"'\n      - 'early-hint Link \"</s.js>; rel=preload\"'\n";

#[test]
fn consecutive_hints_make_one_103_before_the_answer_for_http11() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let cfg = format!("sites:\n  a.test:\n    to: [\"{}\"]\n{HINTS}", b.addr);
        let p = proxy(&cfg, HttpOptions::default());
        let (hint, answer) = client(move || {
            let mut s = connect(p);
            s.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
            let mut pending = Vec::new();
            let hint = read_resp(&mut s, &mut pending, false).unwrap();
            let answer = read_resp(&mut s, &mut pending, false).unwrap();
            (hint, answer)
        })
        .await;
        assert_eq!(hint.status, 103);
        assert!(hint.head.contains("Link: </s.css>; rel=preload\r\n"), "{}", hint.head);
        assert!(hint.head.contains("Link: </s.js>; rel=preload\r\n"), "{}", hint.head);
        assert!(hint.body.is_empty());
        assert_eq!(answer.status, 200, "one 103 only: the next response is the answer");
        assert_eq!(answer.body, b"x");
        assert_eq!(b.seen.borrow().len(), 1);
    });
}

#[test]
fn a_rule_between_two_hints_makes_two_103s() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let cfg = format!(
            "sites:\n  a.test:\n    to: [\"{}\"]\n    http_request:\n      - \"early-hint Link </a.css>\"\n      - \"set-header X-Mid 1\"\n      - \"early-hint Link </b.css>\"\n",
            b.addr
        );
        let p = proxy(&cfg, HttpOptions::default());
        let statuses = client(move || {
            let mut s = connect(p);
            s.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
            let mut pending = Vec::new();
            let first = read_resp(&mut s, &mut pending, false).unwrap();
            let second = read_resp(&mut s, &mut pending, false).unwrap();
            let third = read_resp(&mut s, &mut pending, false).unwrap();
            (first.status, first.head.contains("</a.css>"), second.status, second.head.contains("</b.css>"), third.status)
        })
        .await;
        assert_eq!(statuses, (103, true, 103, true, 200));
        assert_eq!(b.seen.borrow()[0].header("x-mid").as_deref(), Some("1"));
    });
}

#[test]
fn an_http10_client_gets_no_hints() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let cfg = format!("sites:\n  a.test:\n    to: [\"{}\"]\n{HINTS}", b.addr);
        let p = proxy(&cfg, HttpOptions::default());
        let r = client(move || one(p, b"GET / HTTP/1.0\r\nHost: a.test\r\n\r\n").unwrap()).await;
        assert_eq!(r.status, 200, "no 103 for a client of HTTP/1.0");
        assert_eq!(r.body, b"x");
    });
}

#[test]
fn a_site_without_hints_sends_no_103() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let cfg = format!("sites:\n  a.test:\n    to: [\"{}\"]\n", b.addr);
        let p = proxy(&cfg, HttpOptions::default());
        let r = client(move || one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap()).await;
        assert_eq!(r.status, 200);
    });
}

#[test]
fn hints_go_out_as_interim_headers_to_an_http2_client() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let cfg = format!("sites:\n  a.test:\n    to: [\"{}\"]\n{HINTS}", b.addr);
        let p = proxy(&cfg, HttpOptions::default());
        let (first, answer) = client(move || {
            let mut c = Client::connect(p);
            let sid = c.send("GET", "a.test", "/", &[], None);
            // The first head that arrives is the 103; the client keeps the answer after it.
            let first = c.status(sid);
            let answer = c.read(sid);
            (first, answer)
        })
        .await;
        assert_eq!(first, 103);
        assert_eq!(answer.status, 200);
        assert_eq!(answer.body, b"x");
        assert!(answer.headers.iter().all(|(n, _)| n != "link"), "{:?}", answer.headers);
    });
}

#[test]
fn hints_go_out_as_interim_headers_to_an_http3_client() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let cfg = format!("sites:\n  a.test:\n    to: [\"{}\"]\n{HINTS}", b.addr);
        let addr = front3(&service(&cfg, HttpOptions::default()), &["a.test"], None, Settings::default());
        let c = H3Client::connect(addr, "a.test").await;
        let answer = c.read(c.send("GET", "a.test", "/", &[], None)).await;
        assert_eq!(answer.first_status, 103, "the interim head comes first");
        assert_eq!((answer.status, answer.body.as_slice()), (200, &b"x"[..]));
        assert!(answer.headers.iter().all(|(n, _)| n != "link"), "{:?}", answer.headers);
    });
}
