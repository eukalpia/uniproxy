//! Request body and `http_auth_*` fetches (HAProxy 7.3.6, Basic authentication only).

use crate::fetch_common;

use fetch_common::{int, run, s, text};
use uniproxy_acl::ctx::TestCtx;
use uniproxy_acl::sample::Sample;

fn post(body: &[u8]) -> TestCtx {
    TestCtx {
        body: Some(body.to_vec()),
        ..TestCtx::get("/")
    }
}

#[test]
fn req_body_is_the_buffered_bytes() {
    let c = post(b"a=1&b=2");
    match run("req.body", &c, &[]) {
        Some(Sample::Bin(bytes)) => assert_eq!(&*bytes, b"a=1&b=2"),
        other => panic!("expected binary, got {other:?}"),
    }
    assert_eq!(int(run("req.body_len", &c, &[])), Some(7));
    assert!(run("req.body", &TestCtx::get("/"), &[]).is_none());
}

#[test]
fn body_size_is_advertised_content_length() {
    let c = TestCtx {
        body: Some(b"abc".to_vec()),
        ..TestCtx::get("/")
    }
    .header("Content-Length", "99");
    assert_eq!(int(run("req.body_size", &c, &[])), Some(99));
    let no_cl = post(b"abc");
    assert_eq!(
        int(run("req.body_size", &no_cl, &[])),
        Some(3),
        "falls back to buffered length"
    );
}

#[test]
fn body_param_is_first_or_named_and_not_decoded() {
    let c = post(b"a=1&b=x%20y&A=up");
    assert_eq!(text(run("req.body_param", &c, &[])).as_deref(), Some("1"));
    assert_eq!(
        text(run("req.body_param", &c, &[s("b")])).as_deref(),
        Some("x%20y")
    );
    assert!(run("req.body_param", &c, &[s("B")]).is_none());
    assert_eq!(
        text(run("req.body_param", &c, &[s("a"), s("i")])).as_deref(),
        Some("1")
    );
    assert_eq!(text(run("req.body_param", &c, &[s("aa"), s("i")])), None);
    assert_eq!(
        text(run("req.body_param", &c, &[s("b"), s("i")])).as_deref(),
        Some("x%20y")
    );
    assert_eq!(
        text(run("req.body_param", &c, &[s("A"), s("i")])).as_deref(),
        Some("1")
    );
}

fn auth(value: &str) -> TestCtx {
    TestCtx::get("/").header("Authorization", value)
}

#[test]
fn basic_credentials_are_decoded() {
    let c = auth("Basic dXNlcjpwYXNz");
    assert_eq!(
        text(run("http_auth_type", &c, &[])).as_deref(),
        Some("basic")
    );
    assert_eq!(
        text(run("http_auth_user", &c, &[])).as_deref(),
        Some("user")
    );
    assert_eq!(
        text(run("http_auth_pass", &c, &[])).as_deref(),
        Some("pass")
    );
}

#[test]
fn scheme_is_case_insensitive_and_password_may_contain_colons() {
    // base64("user:pa:ss") = dXNlcjpwYTpzcw==
    let c = auth("basic dXNlcjpwYTpzcw==");
    assert_eq!(
        text(run("http_auth_user", &c, &[])).as_deref(),
        Some("user")
    );
    assert_eq!(
        text(run("http_auth_pass", &c, &[])).as_deref(),
        Some("pa:ss")
    );
}

#[test]
fn empty_password_is_a_password() {
    // base64("user:") = dXNlcjo=
    let c = auth("Basic dXNlcjo=");
    assert_eq!(text(run("http_auth_pass", &c, &[])).as_deref(), Some(""));
}

#[test]
fn malformed_base64_gives_no_sample_and_does_not_panic() {
    for bad in [
        "Basic !!!!",
        "Basic dXNlcjpwYXN",
        "Basic dXNl=cjpw",
        "Basic dXNl cjpw",
        "Basic",
        "Basic ====",
    ] {
        let c = auth(bad);
        for name in ["http_auth_type", "http_auth_user", "http_auth_pass"] {
            assert!(run(name, &c, &[]).is_none(), "{name} for {bad:?}");
        }
    }
}

#[test]
fn credentials_without_colon_have_no_user_or_password() {
    // base64("user") = dXNlcg==
    let c = auth("Basic dXNlcg==");
    assert!(run("http_auth_user", &c, &[]).is_none());
    assert!(run("http_auth_pass", &c, &[]).is_none());
}

#[test]
fn other_schemes_and_missing_header_give_no_sample() {
    assert!(run("http_auth_type", &auth("Bearer abc.def.ghi"), &[]).is_none());
    assert!(run("http_auth_user", &TestCtx::get("/"), &[]).is_none());
}

#[test]
fn first_authorization_header_is_used() {
    let c = TestCtx::get("/")
        .header("Authorization", "Basic dXNlcjpwYXNz")
        .header("Authorization", "Basic ZXZlOmV2ZQ==");
    assert_eq!(
        text(run("http_auth_user", &c, &[])).as_deref(),
        Some("user")
    );
}
