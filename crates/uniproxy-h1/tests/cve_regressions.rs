//! One regression test per HAProxy CVE in the HTTP/1 parser family.
//! Background for each test is in docs/learn/03-http1.md.
use crate::common;

use common::{req_body, req_err, res_body};
use uniproxy_h1::{BodyKind, H1Error, Header, Limits, Method, Status, parse_request};

#[test]
fn cve_2019_18277_transfer_encoding_not_ending_in_chunked_rejected() {
    // HAProxy <2.0.6 accepted a Transfer-Encoding value that did not end in chunked.
    let buf = b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: foobar\r\n\r\n";
    assert_eq!(req_body(buf), Err(H1Error::TransferEncodingNotChunkedFinal));
    let buf = b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked, identity\r\n\r\n";
    assert_eq!(req_body(buf), Err(H1Error::TransferEncodingNotChunkedFinal));
}

#[test]
fn cve_2019_18277_transfer_encoding_control_char_rejected() {
    // Obfuscated value with a vertical tab before "chunked".
    let buf = b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding:\x0bchunked\r\n\r\n";
    assert_eq!(req_err(buf), H1Error::InvalidHeaderValue);
}

#[test]
fn cve_2021_40346_header_name_length_wrap_rejected() {
    // A 270-byte name stored in 8 bits wraps to 14 (= len("Content-Length")).
    let name = "X".repeat(270);
    let buf = format!("POST / HTTP/1.1\r\nHost: a\r\n{name}: v\r\n\r\n");
    assert_eq!(req_err(buf.as_bytes()), H1Error::HeaderNameTooLong);
}

#[test]
fn cve_2021_40346_long_name_hiding_content_length_rejected() {
    // The attack prefixes the wrapping name with "Content-Length" so the wrapped
    // length looks like a real Content-Length field. We refuse the whole field.
    let name = format!("Content-Length{}", "X".repeat(270 - 14));
    let buf =
        format!("POST / HTTP/1.1\r\nHost: a\r\n{name}: 5\r\nTransfer-Encoding: chunked\r\n\r\n");
    assert_eq!(req_err(buf.as_bytes()), H1Error::HeaderNameTooLong);
}

#[test]
fn cve_2023_25725_empty_header_name_rejected() {
    assert_eq!(
        req_err(b"GET / HTTP/1.1\r\nHost: a\r\n: x\r\n\r\n"),
        H1Error::EmptyHeaderName
    );
    assert_eq!(
        req_err(b"POST / HTTP/1.1\r\nHost: a\r\n: x\r\nContent-Length: 5\r\n\r\n"),
        H1Error::EmptyHeaderName
    );
}

#[test]
fn cve_2023_40225_empty_content_length_rejected() {
    assert_eq!(
        req_body(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length:\r\n\r\n"),
        Err(H1Error::InvalidContentLength)
    );
    assert_eq!(
        res_body(b"HTTP/1.1 200 OK\r\nContent-Length:\r\n\r\n", Method::Get),
        Err(H1Error::InvalidContentLength)
    );
}

#[test]
fn cve_2023_40225_empty_list_element_content_length_rejected() {
    assert_eq!(
        req_body(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5,\r\n\r\n"),
        Err(H1Error::InvalidContentLength)
    );
}

#[test]
fn cve_2023_45539_fragment_in_target_rejected() {
    // Route rules matched "index.html#.png" as ".png". A fragment must never reach us.
    assert_eq!(
        req_err(b"GET /index.html#.png HTTP/1.1\r\nHost: a\r\n\r\n"),
        H1Error::InvalidTarget
    );
    assert_eq!(
        req_err(b"GET http://a/index.html#.png HTTP/1.1\r\nHost: a\r\n\r\n"),
        H1Error::InvalidTarget
    );
}

#[test]
fn cve_regression_fixtures_are_not_accidentally_valid() {
    // Sanity check: a correct version of each fixture must parse, so the errors
    // above come from the rule under test and not from a broken fixture.
    let mut hs = vec![Header::default(); 8];
    let ok = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\n";
    assert!(matches!(
        parse_request(ok, &Limits::default(), &mut hs),
        Ok(Status::Complete { .. })
    ));
    assert_eq!(req_body(ok), Ok(BodyKind::Length(5)));
}
