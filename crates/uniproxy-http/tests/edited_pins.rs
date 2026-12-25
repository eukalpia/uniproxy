//! The conditions of `use_server`, `ignore_persist` and the like see the request as the
//! `http-request` rules have left it: that is what goes to the server.

use crate::support;

use support::*;
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

const ADMIN_ACL: &str = "    acls:\n      admin: \"hdr(x-admin) -m found\"\n";

#[test]
fn use_server_sees_a_field_that_a_request_rule_has_set() {
    rt::block_on(async {
        let b0 = backend(|_| ok("b0"));
        let b1 = backend(|_| ok("b1"));
        let cfg = format!(
            "sites:\n  a.test:\n    to:\n      - addr: \"{}\"\n        name: s0\n      - addr: \"{}\"\n        name: s1\n    balance: first\n    health: off\n    http_request:\n      - \"set-header x-admin 1\"\n    use_server: [\"s1 if admin\"]\n{ADMIN_ACL}",
            b0.addr, b1.addr
        );
        let p = proxy(&cfg, HttpOptions::default());
        let r = client(move || one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap()).await;
        assert_eq!(r.body, b"b1", "the rule made the request an admin's, so use_server picks s1");
    });
}

#[test]
fn ignore_persist_sees_a_field_that_a_request_rule_has_set() {
    rt::block_on(async {
        let b0 = backend(|_| ok("b0"));
        let b1 = backend(|_| ok("b1"));
        let cfg = format!(
            "sites:\n  a.test:\n    to:\n      - addr: \"{}\"\n        cookie: zero\n        name: s0\n      - addr: \"{}\"\n        cookie: one\n        name: s1\n    balance: first\n    health: off\n    cookie: {{ name: SRV }}\n    http_request:\n      - \"set-header x-admin 1\"\n    ignore_persist: [\"if admin\"]\n{ADMIN_ACL}",
            b0.addr, b1.addr
        );
        let p = proxy(&cfg, HttpOptions::default());
        let r = client(move || one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\nCookie: SRV=one\r\n\r\n").unwrap()).await;
        assert_eq!(r.body, b"b0", "the cookie is not read for this request, so the balancer picks s0");
    });
}
