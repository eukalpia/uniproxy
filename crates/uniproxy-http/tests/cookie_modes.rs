//! Cookie `rewrite`, `prefix` and `preserve` (HAProxy `cookie ... rewrite|prefix`, `preserve`).

use crate::support;

use support::*;
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

fn opts() -> HttpOptions {
    HttpOptions::default()
}

/// A backend that answers with its own `Set-Cookie`.
fn cookie_backend(set_cookie: &'static str, body: &'static str) -> Vec<u8> {
    format!("HTTP/1.1 200 OK\r\nset-cookie: {set_cookie}\r\ncontent-length: {}\r\n\r\n{body}", body.len()).into_bytes()
}

fn two(b0: std::net::SocketAddr, b1: std::net::SocketAddr, cookie_block: &str) -> String {
    format!(
        "sites:\n  a.test:\n    to:\n      - addr: \"{b0}\"\n        cookie: s0\n      - addr: \"{b1}\"\n        cookie: s1\n    balance: first\n    health: off\n    cookie: {{ {cookie_block} }}\n"
    )
}

#[test]
fn prefix_mode_puts_the_server_id_in_front_and_strips_it_from_requests() {
    rt::block_on(async {
        let b0 = backend(|_| cookie_backend("JSESSIONID=abc; path=/", "b0"));
        let b1 = backend(|_| ok("b1"));
        let p = proxy(&two(b0.addr, b1.addr, "name: JSESSIONID, mode: prefix"), opts());
        let (first, second) = client(move || {
            (
                one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap(),
                one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\nCookie: JSESSIONID=s1~xyz\r\n\r\n").unwrap(),
            )
        })
        .await;
        assert_eq!(first.header("set-cookie").as_deref(), Some("JSESSIONID=s0~abc; path=/"));
        assert_eq!(second.body, b"b1", "the prefix names the server");
        assert_eq!(b1.seen.borrow()[0].header("cookie").as_deref(), Some("JSESSIONID=xyz"), "the prefix is stripped");
    });
}

#[test]
fn rewrite_mode_replaces_the_server_cookie_value_with_the_server_id() {
    rt::block_on(async {
        let b0 = backend(|_| cookie_backend("SRV=orig; path=/", "b0"));
        let b1 = backend(|_| ok("b1"));
        let p = proxy(&two(b0.addr, b1.addr, "name: SRV, mode: rewrite"), opts());
        let (first, second) = client(move || {
            (
                one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap(),
                one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\nCookie: SRV=s1\r\n\r\n").unwrap(),
            )
        })
        .await;
        assert_eq!(first.header("set-cookie").as_deref(), Some("SRV=s0; path=/"));
        assert_eq!(second.body, b"b1");
    });
}

#[test]
fn preserve_leaves_a_cookie_the_server_sets_itself() {
    rt::block_on(async {
        let b0 = backend(|_| cookie_backend("SRV=custom; path=/", "b0"));
        let b1 = backend(|_| ok("b1"));
        let p = proxy(&two(b0.addr, b1.addr, "name: SRV, preserve: true"), opts());
        let r = client(move || one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap()).await;
        let sets = r.head.to_ascii_lowercase().matches("set-cookie:").count();
        assert_eq!(sets, 1, "UniProxy adds no cookie of its own: {}", r.head);
        assert_eq!(r.header("set-cookie").as_deref(), Some("SRV=custom; path=/"));
    });
}
