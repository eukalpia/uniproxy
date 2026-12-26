//! Redirects must not become open redirects: an empty prefix must not turn a path that starts with
//! two slashes into a protocol-relative location, a Host that is not a host must not be copied into
//! the location, and the slash that `append-slash` adds goes before the query.

use crate::common::*;
use uniproxy_acl::ctx::TestCtx;
use uniproxy_rules::{Phase, Reply, Verdict};

fn reply(v: &Verdict) -> &Reply {
    match v {
        Verdict::Respond(r) => r,
        other => panic!("expected a reply, not {other:?}"),
    }
}

fn location(rule: &str, ctx: &TestCtx) -> Vec<u8> {
    let rs = parse(Phase::Request, &[rule]).expect("parses");
    let (v, _) = run(&rs, ctx);
    let r = reply(&v);
    assert_eq!(r.headers[0].0, b"Location".to_vec());
    r.headers[0].1.clone()
}

#[test]
fn an_empty_prefix_does_not_make_a_protocol_relative_location() {
    // HAProxy's http_redirect_protect_self_path: "/." in front of "//" or "/\".
    assert_eq!(location("redirect prefix /", &TestCtx::get("//evil.com/x?y=1")), b"/.//evil.com/x?y=1".to_vec());
    assert_eq!(location("redirect prefix /", &TestCtx::get("/\\evil.com")), b"/./\\evil.com".to_vec());
    assert_eq!(location("redirect prefix ''", &TestCtx::get("//evil.com")), b"/.//evil.com".to_vec());
    // A single slash, and a prefix that is not empty, are as they were.
    assert_eq!(location("redirect prefix /", &TestCtx::get("/a//b")), b"/a//b".to_vec());
    assert_eq!(location("redirect prefix https://n.test", &TestCtx::get("//evil.com")), b"https://n.test//evil.com".to_vec());
}

#[test]
fn a_host_that_is_not_a_host_refuses_the_redirect_with_400() {
    for bad in [
        "",
        "evil.com/@x",
        "evil.com?x",
        "u@evil.com",
        "a b",
        "e\u{e9}.test",
        "h\\x",
        "evil.com:99999",
        "evil.com:80:80",
        "[::1",
        "evil.com%2f",
        ":80",
    ] {
        let rs = parse(Phase::Request, &["redirect scheme https"]).expect("parses");
        let (v, _) = run(&rs, &TestCtx::get("//evil.com/a").header("Host", bad));
        assert_eq!(respond_status(&v), 400, "{bad:?}");
    }
    // Missing Host header on redirect scheme must also refuse with 400 rather than emitting https:////...
    let rs = parse(Phase::Request, &["redirect scheme https"]).expect("parses");
    let (v, _) = run(&rs, &TestCtx::get("//evil.com/a"));
    assert_eq!(respond_status(&v), 400);
}

#[test]
fn redirect_prefix_slash_on_bare_absolute_target_keeps_root_slash() {
    assert_eq!(location("redirect prefix /", &TestCtx::get("http://example.com")), b"/".to_vec());
    // The request is about the server itself.
    assert_eq!(location("redirect prefix https://n.test", &TestCtx::get("*")), b"https://n.test/".to_vec());
    assert_eq!(location("redirect prefix https://n.test/app", &TestCtx::get("*")), b"https://n.test/app/".to_vec());
    assert_eq!(location("redirect prefix /", &TestCtx::get("*")), b"/".to_vec());
    assert_eq!(location("redirect prefix /", &TestCtx::get("http://example.com?a=1")), b"/?a=1".to_vec());
}

#[test]
fn redirect_scheme_refuses_an_invalid_scheme_from_format() {
    for bad in ["", "http://evil.com?", "1http", "ht tp"] {
        let rs = parse(Phase::Request, &["redirect scheme %[req.hdr(s)]"]).expect("parses");
        let (v, _) = run(&rs, &TestCtx::get("/a").header("Host", "h.test").header("s", bad));
        assert_eq!(respond_status(&v), 400, "{bad:?}");
    }
}

#[test]
fn a_host_with_a_port_or_an_ip_literal_is_copied() {
    assert_eq!(location("redirect scheme https", &TestCtx::get("/a").header("Host", "h.test:8080")), b"https://h.test:8080/a".to_vec());
    assert_eq!(location("redirect scheme https", &TestCtx::get("/a").header("Host", "[::1]:8443")), b"https://[::1]:8443/a".to_vec());
}

#[test]
fn append_slash_goes_before_the_query() {
    assert_eq!(location("redirect scheme https append-slash", &request()), b"https://example.com/a/b/?x=1".to_vec());
    assert_eq!(
        location("redirect prefix https://new.example append-slash", &TestCtx::get("/a?x=1")),
        b"https://new.example/a/?x=1".to_vec()
    );
    // A path that already ends with a slash gets none.
    assert_eq!(location("redirect scheme https append-slash", &TestCtx::get("/a/?x=1").header("Host", "h")), b"https://h/a/?x=1".to_vec());
}
