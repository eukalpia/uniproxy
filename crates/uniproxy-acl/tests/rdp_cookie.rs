//! `req.rdp_cookie` (configuration.txt 7.3.5): the first `Cookie:` line of an RDP connection
//! request (TPKT + X.224 CR TPDU), with its framing checks.

use crate::fetch_common;
use crate::tls_common;

use fetch_common::*;
use tls_common::rdp_request;
use uniproxy_acl::ctx::TestCtx;
use uniproxy_acl::rdp;
use uniproxy_acl::wire::Parse;

fn cookie_frame(line: &[u8]) -> Vec<u8> {
    // LI covers the fixed X.224 part and the variable part, which holds the cookie line.
    rdp_request(line)
}

fn with_payload(payload: &[u8]) -> TestCtx {
    let mut c = TestCtx::get("/");
    c.req_payload = Some(payload.to_vec());
    c
}

fn named(p: Parse<rdp::Cookie<'_>>) -> (Vec<u8>, Vec<u8>) {
    match p {
        Parse::Complete(c) => (c.name.to_vec(), c.value.to_vec()),
        other => panic!("expected a cookie, got {other:?}"),
    }
}

// --- The parser ------------------------------------------------------------------------------

#[test]
fn mstshash_cookie_is_read_from_the_connection_request() {
    let frame = cookie_frame(b"Cookie: mstshash=alice\r\n");
    assert_eq!(
        named(rdp::cookie(&frame)),
        (b"mstshash".to_vec(), b"alice".to_vec())
    );
}

#[test]
fn cookie_without_equals_has_an_empty_value() {
    let frame = cookie_frame(b"Cookie: flag\r\n");
    assert_eq!(named(rdp::cookie(&frame)), (b"flag".to_vec(), Vec::new()));
}

#[test]
fn cookie_with_an_empty_name_is_not_a_cookie() {
    let frame = cookie_frame(b"Cookie: =value\r\n");
    assert!(matches!(rdp::cookie(&frame), Parse::Invalid));
}

#[test]
fn only_the_first_cookie_line_is_read() {
    let frame = cookie_frame(b"Cookie: mstshash=first\r\nCookie: other=second\r\n");
    assert_eq!(
        named(rdp::cookie(&frame)),
        (b"mstshash".to_vec(), b"first".to_vec())
    );
}

#[test]
fn cookie_prefix_must_be_exact() {
    let frame = cookie_frame(b"cookie: mstshash=alice\r\n");
    assert!(matches!(rdp::cookie(&frame), Parse::Invalid));
}

#[test]
fn request_without_a_cookie_is_invalid_for_the_cookie_fetch() {
    // RDP_NEG_REQ (type 1, length 8) and no Cookie line.
    let frame = rdp_request(&[1, 0, 8, 0, 0, 0, 0, 0]);
    assert!(matches!(rdp::cookie(&frame), Parse::Invalid));
}

#[test]
fn every_proper_prefix_of_a_cookie_frame_is_partial() {
    let frame = cookie_frame(b"Cookie: mstshash=alice\r\n");
    for k in 0..frame.len() {
        assert!(
            matches!(rdp::cookie(&frame[..k]), Parse::Partial),
            "prefix of {k} bytes"
        );
    }
}

#[test]
fn cookie_line_without_crlf_inside_the_frame_is_invalid() {
    let mut frame = cookie_frame(b"Cookie: mstshash=alice\r\n");
    // Declare a frame that ends before the CRLF.
    let total = 11 + 10u16;
    frame[2..4].copy_from_slice(&total.to_be_bytes());
    assert!(matches!(
        rdp::cookie(&frame[..total as usize]),
        Parse::Invalid
    ));
}

#[test]
fn wrong_tpkt_version_is_invalid() {
    let mut frame = cookie_frame(b"Cookie: a=b\r\n");
    frame[0] = 2;
    assert!(matches!(rdp::cookie(&frame), Parse::Invalid));
}

#[test]
fn tpkt_length_below_the_headers_is_invalid() {
    let mut frame = cookie_frame(b"Cookie: a=b\r\n");
    frame[2..4].copy_from_slice(&10u16.to_be_bytes());
    assert!(matches!(rdp::cookie(&frame), Parse::Invalid));
}

#[test]
fn x224_length_indicator_below_six_is_invalid() {
    let mut frame = cookie_frame(b"Cookie: a=b\r\n");
    frame[4] = 5;
    assert!(matches!(rdp::cookie(&frame), Parse::Invalid));
}

#[test]
fn x224_code_other_than_connection_request_is_invalid() {
    let mut frame = cookie_frame(b"Cookie: a=b\r\n");
    frame[5] = 0xd0; // CC: connection confirm
    assert!(matches!(rdp::cookie(&frame), Parse::Invalid));
}

#[test]
fn short_input_is_partial() {
    assert!(matches!(rdp::cookie(&[]), Parse::Partial));
    assert!(matches!(rdp::cookie(&[3, 0, 0]), Parse::Partial));
}

// --- The fetch ------------------------------------------------------------------------------

#[test]
fn fetch_returns_the_value_of_the_first_cookie_without_a_name() {
    let ctx = with_payload(&rdp_request(b"Cookie: mstshash=alice\r\n"));
    assert_eq!(text(run("req.rdp_cookie", &ctx, &[])), Some("alice".into()));
}

#[test]
fn fetch_with_a_name_matches_case_insensitively() {
    let ctx = with_payload(&rdp_request(b"Cookie: mstshash=alice\r\n"));
    assert_eq!(
        text(run("req.rdp_cookie", &ctx, &[s("MSTSHASH")])),
        Some("alice".into())
    );
    assert_eq!(
        text(run("rdp_cookie", &ctx, &[s("mstshash")])),
        Some("alice".into())
    );
}

#[test]
fn fetch_with_another_name_is_absent() {
    let ctx = with_payload(&rdp_request(b"Cookie: mstshash=alice\r\n"));
    assert_eq!(text(run("req.rdp_cookie", &ctx, &[s("msts")])), None);
}

#[test]
fn fetch_is_absent_while_the_cookie_is_incomplete() {
    let frame = cookie_frame(b"Cookie: mstshash=alice\r\n");
    let ctx = with_payload(&frame[..frame.len() - 2]);
    assert_eq!(text(run("req.rdp_cookie", &ctx, &[])), None);
}

#[test]
fn fetch_without_payload_is_absent() {
    assert_eq!(text(run("req.rdp_cookie", &TestCtx::get("/"), &[])), None);
}

// --- The count ------------------------------------------------------------------------------

#[test]
fn cookie_count_is_one_when_the_cookie_is_there_and_zero_otherwise() {
    let ctx = with_payload(&rdp_request(b"Cookie: mstshash=alice\r\n"));
    assert_eq!(int(run("req.rdp_cookie_cnt", &ctx, &[])), Some(1));
    assert_eq!(int(run("rdp_cookie_cnt", &ctx, &[s("MSTSHASH")])), Some(1));
    assert_eq!(int(run("req.rdp_cookie_cnt", &ctx, &[s("msts")])), Some(0));
    let none = with_payload(&rdp_request(&[1, 0, 8, 0, 0, 0, 0, 0]));
    assert_eq!(int(run("req.rdp_cookie_cnt", &none, &[])), Some(0));
}

#[test]
fn cookie_count_waits_while_the_cookie_may_still_arrive() {
    let frame = cookie_frame(b"Cookie: mstshash=alice\r\n");
    let mut ctx = with_payload(&frame[..frame.len() - 2]);
    ctx.may_change = true;
    assert_eq!(int(run("req.rdp_cookie_cnt", &ctx, &[])), None);
    ctx.may_change = false;
    assert_eq!(int(run("req.rdp_cookie_cnt", &ctx, &[])), Some(0));
}
