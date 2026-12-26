//! `http-after-response`: rules that run on every response, after `http-response`, including
//! the replies the proxy makes itself (a rule's `deny` / `return`).

use crate::support;

use support::*;
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

#[test]
fn after_response_edits_proxied_responses_after_http_response() {
    rt::block_on(async {
        let b = backend(|_| b"HTTP/1.1 200 OK\r\nX-Stage: backend\r\ncontent-length: 2\r\n\r\nok".to_vec());
        let cfg = format!(
            "sites:\n  a.test:\n    to: [\"{}\"]\n    http_response:\n      - \"set-header X-Stage response\"\n    http_after_response:\n      - \"set-header X-Stage after\"\n      - \"set-header X-After yes\"\n",
            b.addr
        );
        let p = proxy(&cfg, HttpOptions::default());
        let r = client(move || one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap()).await;
        assert_eq!(r.status, 200);
        assert_eq!(r.header("x-stage").as_deref(), Some("after"), "{}", r.head);
        assert_eq!(r.header("x-after").as_deref(), Some("yes"));
    });
}

#[test]
fn route_after_response_rules_run_for_that_route_only() {
    rt::block_on(async {
        let old = backend(|_| ok("old"));
        let new = backend(|_| ok("new"));
        let cfg = format!(
            "sites:\n  a.test:\n    routes:\n      - path: /v2/*\n        to: [\"{}\"]\n        http_after_response:\n          - \"set-header X-Route v2\"\n      - to: [\"{}\"]\n",
            new.addr, old.addr
        );
        let p = proxy(&cfg, HttpOptions::default());
        let (v2, v1) = client(move || {
            (
                one(p, b"GET /v2/x HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap(),
                one(p, b"GET /v1/x HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap(),
            )
        })
        .await;
        assert_eq!(v2.header("x-route").as_deref(), Some("v2"));
        assert_eq!(v1.header("x-route"), None);
    });
}

#[test]
fn after_response_also_edits_the_replies_of_deny_rules() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let cfg = format!(
            "sites:\n  a.test:\n    to: [\"{}\"]\n    http_request:\n      - \"deny status 403 if {{ path /no }}\"\n    http_after_response:\n      - \"set-header X-After yes\"\n      - \"set-status 451 if {{ status 403 }}\"\n",
            b.addr
        );
        let p = proxy(&cfg, HttpOptions::default());
        let (denied, ok_resp) = client(move || {
            (
                one(p, b"GET /no HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap(),
                one(p, b"GET /yes HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap(),
            )
        })
        .await;
        assert_eq!(denied.status, 451);
        assert_eq!(denied.header("x-after").as_deref(), Some("yes"));
        assert_eq!(ok_resp.header("x-after").as_deref(), Some("yes"));
        assert_eq!(b.seen.borrow().len(), 1, "the denied request reached the backend");
    });
}

#[test]
fn after_response_edits_the_404_of_a_route_miss() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let cfg = format!(
            "sites:\n  a.test:\n    routes:\n      - path: /v2/*\n        to: [\"{}\"]\n    http_after_response:\n      - \"set-header X-After yes\"\n",
            b.addr
        );
        let p = proxy(&cfg, HttpOptions::default());
        let r = client(move || one(p, b"GET /v1/x HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap()).await;
        assert_eq!(r.status, 404);
        assert_eq!(r.header("x-after").as_deref(), Some("yes"), "{}", r.head);
    });
}

#[test]
fn after_response_edits_the_403_of_restricted_header_names() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let cfg = format!(
            "sites:\n  a.test:\n    to: [\"{}\"]\n    options:\n      restrict_req_hdr_names: reject\n    http_after_response:\n      - \"set-header X-After yes\"\n",
            b.addr
        );
        let p = proxy(&cfg, HttpOptions::default());
        let r = client(move || one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\nX_Bad: 1\r\n\r\n").unwrap()).await;
        assert_eq!(r.status, 403);
        assert_eq!(r.header("x-after").as_deref(), Some("yes"), "{}", r.head);
    });
}

#[test]
fn after_response_edits_the_503_of_a_dead_backend() {
    rt::block_on(async {
        let dead = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap()
        };
        let cfg = format!(
            "sites:\n  a.test:\n    to: [\"{dead}\"]\n    http_after_response:\n      - \"set-header X-After yes\"\n"
        );
        let p = proxy(&cfg, HttpOptions::default());
        let r = client(move || one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap()).await;
        assert_eq!(r.status, 503);
        assert_eq!(r.header("x-after").as_deref(), Some("yes"), "{}", r.head);
    });
}

#[test]
fn after_response_edits_the_413_of_a_too_large_body() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let cfg = format!(
            "limits:\n  max_body: 10b\nsites:\n  a.test:\n    to: [\"{}\"]\n    http_after_response:\n      - \"set-header X-After yes\"\n",
            b.addr
        );
        let p = proxy(&cfg, HttpOptions::default());
        let r = client(move || {
            one(p, b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 11\r\n\r\n01234567890").unwrap()
        })
        .await;
        assert_eq!(r.status, 413);
        assert_eq!(r.header("x-after").as_deref(), Some("yes"), "{}", r.head);
    });
}

#[test]
fn an_after_response_rule_that_breaks_the_reply_gives_haproxys_500() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        // 700 is not a status line any client accepts: the reply becomes HAProxy's 500 page,
        // once, and the after-response rules do not run again on it.
        let cfg = format!(
            "sites:\n  a.test:\n    to: [\"{}\"]\n    http_request:\n      - \"deny status 403 if {{ path /no }}\"\n    http_after_response:\n      - \"set-status 700\"\n",
            b.addr
        );
        let p = proxy(&cfg, HttpOptions::default());
        let r = client(move || one(p, b"GET /no HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap()).await;
        assert_eq!(r.status, 500);
        assert_eq!(r.header("content-length").as_deref(), Some("97"));
        assert_eq!(b.seen.borrow().len(), 0);
    });
}

#[test]
fn after_response_edits_the_408_and_413_from_waiting_for_a_body() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let cfg = format!(
            "limits:\n  max_body: 10b\nsites:\n  a.test:\n    to: [\"{}\"]\n    http_request:\n      - \"wait-for-body time 120ms at-least 4\"\n    http_after_response:\n      - \"set-header X-After yes\"\n",
            b.addr
        );
        let p = proxy(&cfg, HttpOptions::default());
        let (timeout, too_big) = client(move || {
            let timeout = one(p, b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 4\r\n\r\n").unwrap();
            let too_big = one(
                p,
                b"POST / HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\n\r\nb\r\n01234567890\r\n0\r\n\r\n",
            )
            .unwrap();
            (timeout, too_big)
        })
        .await;
        assert_eq!(timeout.status, 408);
        assert_eq!(timeout.header("x-after").as_deref(), Some("yes"), "{}", timeout.head);
        assert_eq!(too_big.status, 413);
        assert_eq!(too_big.header("x-after").as_deref(), Some("yes"), "{}", too_big.head);
        assert_eq!(b.seen.borrow().len(), 0);
    });
}
