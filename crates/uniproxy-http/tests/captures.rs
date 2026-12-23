//! Captures as rules see them: the `unique-id` fetch, `capture.req.hdr(n)` / `capture.res.hdr(n)`,
//! declared capture slots, and `http-request capture <expr> id <n>`.

use crate::support;

use support::*;
use uniproxy_http::{HttpOptions, HttpService};
use uniproxy_rt as rt;

#[test]
fn unique_id_fetch_is_visible_to_rules() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let cfg = format!(
            "sites:\n  a.test:\n    to: [\"{}\"]\n    unique_id:\n      format: \"id-%[src]\"\n    http_request:\n      - \"set-header X-Seen %[unique-id]\"\n",
            b.addr
        );
        let p = proxy(&cfg, HttpOptions::default());
        client(move || one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap()).await;
        let seen = b.seen.borrow();
        assert_eq!(seen[0].header("x-seen").as_deref(), Some("id-127.0.0.1"));
    });
}

#[test]
fn capture_req_hdr_fetch_reads_the_header_capture_cut_to_its_length() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let cfg = format!(
            "sites:\n  a.test:\n    to: [\"{}\"]\n    captures:\n      request:\n        - header: x-req\n          len: 4\n    http_request:\n      - \"set-header X-Got %[capture.req.hdr(0)]\"\n",
            b.addr
        );
        let p = proxy(&cfg, HttpOptions::default());
        client(move || one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\nX-Req: 123456\r\n\r\n").unwrap()).await;
        let seen = b.seen.borrow();
        assert_eq!(seen[0].header("x-got").as_deref(), Some("1234"));
    });
}

#[test]
fn capture_res_hdr_fetch_reads_the_response_capture_in_response_rules() {
    rt::block_on(async {
        let b = backend(|_| b"HTTP/1.1 200 OK\r\nX-Res: abcdefghij\r\ncontent-length: 2\r\n\r\nok".to_vec());
        let cfg = format!(
            "sites:\n  a.test:\n    to: [\"{}\"]\n    captures:\n      response:\n        - header: x-res\n          len: 8\n    http_response:\n      - \"set-header X-Got %[capture.res.hdr(0)]\"\n",
            b.addr
        );
        let p = proxy(&cfg, HttpOptions::default());
        let r = client(move || one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap()).await;
        assert_eq!(r.header("x-got").as_deref(), Some("abcdefgh"), "{}", r.head);
    });
}

#[test]
fn http_request_capture_id_fills_a_declared_slot_read_by_the_fetch() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        // Slot 0 is declared (no header): only `capture ... id 0` fills it.
        let cfg = format!(
            "sites:\n  a.test:\n    to: [\"{}\"]\n    captures:\n      request:\n        - len: 3\n    http_request:\n      - \"capture req.hdr(x-req) id 0\"\n      - \"set-header X-Got %[capture.req.hdr(0)]\"\n",
            b.addr
        );
        let p = proxy(&cfg, HttpOptions::default());
        client(move || one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\nX-Req: abcdef\r\n\r\n").unwrap()).await;
        let seen = b.seen.borrow();
        assert_eq!(seen[0].header("x-got").as_deref(), Some("abc"));
    });
}

#[test]
fn capture_id_must_name_a_declared_slot() {
    let cfg = "sites:\n  a.test:\n    to: [\"10.0.0.1:80\"]\n    captures:\n      request:\n        - header: x-req\n          len: 4\n    http_request:\n      - \"capture req.hdr(x-req) id 0\"\n";
    let config = uniproxy_config::from_yaml(cfg, "t.yaml").unwrap();
    let r = rt::block_on(async {
        HttpService::build(&config, HttpOptions::default(), |a| match a {
            uniproxy_config::model::Address::Ip(sa) => Ok(*sa),
            o => Err(format!("{o:?}")),
        })
        .map(|_| ())
    });
    let err = r.expect_err("slot 0 is a header capture, not a declared slot");
    assert!(err.contains("not a declared capture"), "{err}");
}
