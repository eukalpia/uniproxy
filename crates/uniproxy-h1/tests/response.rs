//! Status-line rules for responses.
use crate::common;

use common::res_err;
use uniproxy_h1::{H1Error, Header, Limits, Status, Version, parse_response};

/// (version, status, reason, header count)
type Parsed = (Version, u16, Vec<u8>, usize);

fn parse(buf: &[u8]) -> Result<Status<Parsed>, H1Error> {
    let mut hs = vec![Header::default(); 64];
    parse_response(buf, &Limits::default(), &mut hs).map(|s| match s {
        Status::Complete { value, head_len } => Status::Complete {
            value: (
                value.version,
                value.status,
                value.reason.to_vec(),
                value.headers.len(),
            ),
            head_len,
        },
        Status::Partial => Status::Partial,
    })
}

#[test]
fn parses_status_line_and_headers() {
    let buf = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi";
    match parse(buf) {
        Ok(Status::Complete { value, head_len }) => {
            assert_eq!(value, (Version::Http11, 200, b"OK".to_vec(), 1));
            assert_eq!(head_len, buf.len() - 2);
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn reason_phrase_may_be_empty_but_the_space_is_required() {
    match parse(b"HTTP/1.1 204 \r\n\r\n") {
        Ok(Status::Complete { value, .. }) => assert_eq!(value.2, Vec::<u8>::new()),
        other => panic!("unexpected {other:?}"),
    }
    assert_eq!(
        res_err(b"HTTP/1.1 200\r\n\r\n"),
        H1Error::MalformedStatusLine
    );
}

#[test]
fn reason_phrase_with_control_char_is_rejected() {
    assert_eq!(
        res_err(b"HTTP/1.1 200 O\x01K\r\n\r\n"),
        H1Error::InvalidReasonPhrase
    );
}

#[test]
fn status_code_must_be_three_digits_in_range() {
    assert_eq!(
        res_err(b"HTTP/1.1 2x0 OK\r\n\r\n"),
        H1Error::InvalidStatusCode
    );
    assert_eq!(
        res_err(b"HTTP/1.1 099 X\r\n\r\n"),
        H1Error::InvalidStatusCode
    );
    assert_eq!(
        res_err(b"HTTP/1.1 000 X\r\n\r\n"),
        H1Error::InvalidStatusCode
    );
    assert_eq!(
        res_err(b"HTTP/1.1 20 OK\r\n\r\n"),
        H1Error::MalformedStatusLine
    );
}

#[test]
fn status_code_bounds_are_inclusive() {
    assert!(matches!(
        parse(b"HTTP/1.1 100 Continue\r\n\r\n"),
        Ok(Status::Complete { .. })
    ));
    assert!(matches!(
        parse(b"HTTP/1.1 999 X\r\n\r\n"),
        Ok(Status::Complete { .. })
    ));
}

#[test]
fn unsupported_response_version_is_505() {
    let err = res_err(b"HTTP/2.0 200 OK\r\n\r\n");
    assert_eq!(err, H1Error::VersionNotSupported);
    assert_eq!(err.status_code(), 505);
    assert_eq!(
        res_err(b"HTTX/1.1 200 OK\r\n\r\n"),
        H1Error::VersionNotSupported
    );
}

#[test]
fn response_does_not_require_host() {
    assert!(matches!(
        parse(b"HTTP/1.0 200 OK\r\nServer: x\r\n\r\n"),
        Ok(Status::Complete { .. })
    ));
}

#[test]
fn partial_status_line_waits_for_more_input() {
    let full = b"HTTP/1.1 200 OK\r\nX: 1\r\n\r\n";
    for k in 0..full.len() {
        assert!(
            matches!(parse(&full[..k]), Ok(Status::Partial)),
            "prefix {k}"
        );
    }
}

#[test]
fn response_head_rules_match_request_rules() {
    assert_eq!(
        res_err(b"HTTP/1.1 200 OK\r\nX: a\r\n b\r\n\r\n"),
        H1Error::ObsFold
    );
    assert_eq!(res_err(b"HTTP/1.1 200 OK\nX: a\r\n\r\n"), H1Error::BareLf);
    assert_eq!(
        res_err(b"HTTP/1.1 200 OK\r\nX : a\r\n\r\n"),
        H1Error::WhitespaceBeforeColon
    );
}

#[test]
fn leading_crlf_is_not_tolerated_in_responses() {
    // Only requests get the one-leading-CRLF allowance (RFC 9112 2.2).
    assert_eq!(
        res_err(b"\r\nHTTP/1.1 200 OK\r\n\r\n"),
        H1Error::MalformedStatusLine
    );
}
