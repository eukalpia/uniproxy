//! `req.hdrs`, `res.hdrs` and their `_bin` forms, `http_auth_bearer`, `capture.req.*`
//! (HAProxy 7.3.6).
//!
//! Rules under test:
//! - `hdrs` is `Name: value` per header line, values trimmed, then the empty line that ends
//!   the block. `hdrs_bin` is an SPOE length (varint) and bytes per name and value, ending in
//!   two zero lengths.
//! - `http_auth_bearer` needs the `Bearer` scheme, compared without case; the token is the
//!   rest of the header value after the scheme.
//! - `capture.req.*` is the request line as received, the version with an `HTTP/` prefix.

use crate::fetch_common;

use fetch_common::{run, s, text};
use uniproxy_acl::ctx::TestCtx;
use uniproxy_acl::sample::Sample;

fn bin(sample: Option<Sample<'_>>) -> Option<Vec<u8>> {
    match sample? {
        Sample::Bin(b) | Sample::Str(b) => Some(b.into_owned()),
        other => panic!("expected bytes, got {other:?}"),
    }
}

#[test]
fn req_hdrs_is_each_header_line_then_the_empty_line() {
    let c = TestCtx::get("/")
        .header("Host", "example.com")
        .header("X-A", "   spaced  ");
    assert_eq!(
        text(run("req.hdrs", &c, &[])).as_deref(),
        Some("Host: example.com\r\nX-A: spaced\r\n\r\n")
    );
}

#[test]
fn hdrs_without_headers_is_only_the_empty_line() {
    assert_eq!(text(run("req.hdrs", &TestCtx::get("/"), &[])).as_deref(), Some("\r\n"));
    assert_eq!(text(run("res.hdrs", &TestCtx::default(), &[])).as_deref(), Some("\r\n"));
}

#[test]
fn req_hdrs_bin_is_length_prefixed_pairs_then_two_zero_lengths() {
    let c = TestCtx::get("/").header("Host", "ex");
    assert_eq!(
        bin(run("req.hdrs_bin", &c, &[])),
        Some(vec![4, b'H', b'o', b's', b't', 2, b'e', b'x', 0, 0])
    );
}

#[test]
fn hdrs_bin_lengths_use_the_spoe_varint_above_239() {
    // 239 is one byte; 240 starts the two-byte form: 0xF0 | 240 low bits, then (n-240) >> 4.
    let long_ok = "v".repeat(239);
    let c = TestCtx::get("/").header("X-A", &long_ok);
    let out = bin(run("req.hdrs_bin", &c, &[])).expect("bin");
    assert_eq!(&out[..4], &[3, b'X', b'-', b'A']);
    assert_eq!(out[4], 239);

    let long = "v".repeat(300);
    let c = TestCtx::get("/").header("X-A", &long);
    let out = bin(run("req.hdrs_bin", &c, &[])).expect("bin");
    assert_eq!(&out[4..6], &[0xFC, 0x03]);
    assert_eq!(out.len(), 4 + 2 + 300 + 2);
    assert_eq!(&out[out.len() - 2..], &[0, 0]);
}

#[test]
fn res_hdrs_and_res_hdrs_bin_read_the_response_headers() {
    let mut c = TestCtx::get("/").header("Host", "request-only");
    c.res_headers.push((b"Server".to_vec(), b"srv".to_vec()));
    assert_eq!(text(run("res.hdrs", &c, &[])).as_deref(), Some("Server: srv\r\n\r\n"));
    assert_eq!(
        bin(run("res.hdrs_bin", &c, &[])),
        Some(vec![6, b'S', b'e', b'r', b'v', b'e', b'r', 3, b's', b'r', b'v', 0, 0])
    );
}

#[test]
fn bearer_token_follows_the_scheme_without_case_check_of_the_token() {
    let c = TestCtx::get("/").header("Authorization", "bearer  abc.def-1");
    assert_eq!(text(run("http_auth_bearer", &c, &[])).as_deref(), Some("abc.def-1"));
    let custom = TestCtx::get("/").header("X-Token", "Bearer t1");
    assert_eq!(text(run("http_auth_bearer", &custom, &[s("x-token")])).as_deref(), Some("t1"));
}

#[test]
fn bearer_rejects_other_schemes_and_missing_parts() {
    for value in ["Basic dXNlcjpwYXNz", "Bearer", "Bearer ", "Bearerx tok", " ", ""] {
        let c = TestCtx::get("/").header("Authorization", value);
        assert!(run("http_auth_bearer", &c, &[]).is_none(), "value {value:?}");
    }
    assert!(run("http_auth_bearer", &TestCtx::get("/"), &[]).is_none());
}

#[test]
fn bearer_uses_the_first_authorization_header() {
    let c = TestCtx::get("/")
        .header("Authorization", "Basic xx")
        .header("Authorization", "Bearer second");
    assert!(run("http_auth_bearer", &c, &[]).is_none());
}

#[test]
fn capture_req_fields_are_the_request_line_as_received() {
    let c = TestCtx::get("/x/y?z=1");
    assert_eq!(text(run("capture.req.method", &c, &[])).as_deref(), Some("GET"));
    assert_eq!(text(run("capture.req.uri", &c, &[])).as_deref(), Some("/x/y?z=1"));
    assert_eq!(text(run("capture.req.ver", &c, &[])).as_deref(), Some("HTTP/1.1"));
    assert!(run("capture.req.ver", &TestCtx::default(), &[]).is_none());
}
