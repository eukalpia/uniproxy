//! Connection-level helpers.
mod common;

use uniproxy_h1::{Header, connection_tokens, expects_continue, is_hop_by_hop};

fn h(name: &'static [u8], value: &'static [u8]) -> Header<'static> {
    Header { name, value }
}

#[test]
fn connection_close_and_keep_alive_are_detected_case_insensitively() {
    let f = connection_tokens(&[h(b"Connection", b"Close")]);
    assert!(f.close && !f.keep_alive && !f.upgrade);
    let f = connection_tokens(&[h(b"connection", b"keep-alive")]);
    assert!(!f.close && f.keep_alive);
}

#[test]
fn connection_list_across_several_fields_is_merged() {
    let f = connection_tokens(&[
        h(b"Connection", b"TE, keep-alive"),
        h(b"Connection", b"upgrade"),
    ]);
    assert!(f.keep_alive && f.upgrade && !f.close);
}

#[test]
fn no_connection_header_gives_no_flags() {
    let f = connection_tokens(&[h(b"Host", b"a")]);
    assert_eq!((f.close, f.keep_alive, f.upgrade), (false, false, false));
}

#[test]
fn hop_by_hop_names_are_recognised() {
    for name in [
        &b"Connection"[..],
        b"keep-alive",
        b"Proxy-Connection",
        b"TE",
        b"Trailer",
        b"Transfer-Encoding",
        b"Upgrade",
        b"CONNECTION",
    ] {
        assert!(is_hop_by_hop(name), "{}", String::from_utf8_lossy(name));
    }
}

#[test]
fn end_to_end_names_are_not_hop_by_hop() {
    for name in [&b"Host"[..], b"Content-Length", b"Accept", b"Content-Type"] {
        assert!(!is_hop_by_hop(name));
    }
}

#[test]
fn expect_100_continue_is_detected() {
    assert!(expects_continue(&[h(b"Expect", b"100-continue")]));
    assert!(expects_continue(&[h(b"expect", b"100-Continue")]));
    assert!(!expects_continue(&[h(b"Expect", b"something-else")]));
    assert!(!expects_continue(&[h(b"Host", b"100-continue")]));
    assert!(!expects_continue(&[]));
}

#[test]
fn trailers_cannot_set_what_was_checked_in_the_head() {
    for name in ["Content-Length", "transfer-encoding", "HOST", "Set-Cookie", "X-Forwarded-For", "access-control-allow-origin", "If-Match", "Connection"] {
        assert!(uniproxy_h1::is_forbidden_trailer(name.as_bytes()), "{name}");
    }
    for name in ["grpc-status", "grpc-message", "Server-Timing", "Digest", "x-checksum", "x-forwarded", "i"] {
        assert!(!uniproxy_h1::is_forbidden_trailer(name.as_bytes()), "{name}");
    }
}
