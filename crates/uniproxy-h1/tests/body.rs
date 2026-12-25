//! Body framing for requests and responses (RFC 9112 section 6).
use crate::common;

use common::{req_body, res_body};
use uniproxy_h1::{BodyKind, H1Error, Method};

fn post(headers: &str) -> String {
    format!("POST / HTTP/1.1\r\nHost: a\r\n{headers}\r\n")
}

fn body(headers: &str) -> Result<BodyKind, H1Error> {
    req_body(post(headers).as_bytes())
}

#[test]
fn request_without_framing_headers_has_no_body() {
    assert_eq!(
        req_body(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"),
        Ok(BodyKind::None)
    );
}

#[test]
fn content_length_gives_length() {
    assert_eq!(body("Content-Length: 5\r\n"), Ok(BodyKind::Length(5)));
    assert_eq!(body("Content-Length: 0\r\n"), Ok(BodyKind::Length(0)));
    assert_eq!(body("Content-Length: 007\r\n"), Ok(BodyKind::Length(7)));
}

#[test]
fn a_content_length_fits_a_signed_number() {
    assert_eq!(body("Content-Length: 9223372036854775808\r\n"), Err(H1Error::InvalidContentLength));
    assert_eq!(
        body("Content-Length: 9223372036854775807\r\n"),
        Ok(BodyKind::Length(i64::MAX as u64))
    );
}

#[test]
fn content_length_must_be_digits_only() {
    for bad in [
        "+5", "-5", "5a", "0x5", "5 6", "1_0", "1.0", "\"5\"", "5\t6",
    ] {
        assert_eq!(
            body(&format!("Content-Length: {bad}\r\n")),
            Err(H1Error::InvalidContentLength),
            "value {bad:?}"
        );
    }
}

#[test]
fn empty_content_length_is_rejected() {
    assert_eq!(
        body("Content-Length:\r\n"),
        Err(H1Error::InvalidContentLength)
    );
}

#[test]
fn content_length_overflow_is_rejected() {
    assert_eq!(
        body("Content-Length: 18446744073709551616\r\n"),
        Err(H1Error::InvalidContentLength)
    );
    assert_eq!(
        body("Content-Length: 99999999999999999999999\r\n"),
        Err(H1Error::InvalidContentLength)
    );
}

#[test]
fn content_length_list_with_equal_values_is_accepted() {
    assert_eq!(body("Content-Length: 5, 5\r\n"), Ok(BodyKind::Length(5)));
    assert_eq!(body("Content-Length: 5,5,5\r\n"), Ok(BodyKind::Length(5)));
}

#[test]
fn content_length_list_with_different_values_is_rejected() {
    assert_eq!(
        body("Content-Length: 5, 6\r\n"),
        Err(H1Error::ConflictingContentLength)
    );
}

#[test]
fn duplicate_content_length_fields_must_agree() {
    assert_eq!(
        body("Content-Length: 5\r\nContent-Length: 6\r\n"),
        Err(H1Error::ConflictingContentLength)
    );
    assert_eq!(
        body("Content-Length: 5\r\ncontent-length: 5\r\n"),
        Ok(BodyKind::Length(5))
    );
}

#[test]
fn empty_list_element_in_content_length_is_rejected() {
    assert_eq!(
        body("Content-Length: 5,\r\n"),
        Err(H1Error::InvalidContentLength)
    );
    assert_eq!(
        body("Content-Length: 5,,5\r\n"),
        Err(H1Error::InvalidContentLength)
    );
}

#[test]
fn request_with_content_length_and_transfer_encoding_is_rejected_in_either_order() {
    assert_eq!(
        body("Content-Length: 5\r\nTransfer-Encoding: chunked\r\n"),
        Err(H1Error::ContentLengthWithTransferEncoding)
    );
    assert_eq!(
        body("Transfer-Encoding: chunked\r\nContent-Length: 5\r\n"),
        Err(H1Error::ContentLengthWithTransferEncoding)
    );
}

#[test]
fn transfer_encoding_chunked_gives_chunked() {
    assert_eq!(
        body("Transfer-Encoding: chunked\r\n"),
        Ok(BodyKind::Chunked)
    );
    assert_eq!(
        body("Transfer-Encoding:   Chunked  \r\n"),
        Ok(BodyKind::Chunked)
    );
    assert_eq!(
        body("transfer-encoding: CHUNKED\r\n"),
        Ok(BodyKind::Chunked)
    );
}

#[test]
fn transfer_encoding_whose_last_coding_is_not_chunked_is_rejected() {
    assert_eq!(
        body("Transfer-Encoding: foobar\r\n"),
        Err(H1Error::TransferEncodingNotChunkedFinal)
    );
    assert_eq!(
        body("Transfer-Encoding: chunked, gzip\r\n"),
        Err(H1Error::TransferEncodingNotChunkedFinal)
    );
}

#[test]
fn coding_before_chunked_is_501_because_we_cannot_decode_it() {
    let err = body("Transfer-Encoding: gzip, chunked\r\n").unwrap_err();
    assert_eq!(err, H1Error::UnsupportedTransferEncoding);
    assert_eq!(err.status_code(), 501);
    assert_eq!(
        body("Transfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n"),
        Err(H1Error::UnsupportedTransferEncoding)
    );
}

#[test]
fn malformed_transfer_encoding_lists_are_rejected() {
    assert_eq!(
        body("Transfer-Encoding:\r\n"),
        Err(H1Error::InvalidTransferEncoding)
    );
    assert_eq!(
        body("Transfer-Encoding: chunked,\r\n"),
        Err(H1Error::InvalidTransferEncoding)
    );
    assert_eq!(
        body("Transfer-Encoding: ,chunked\r\n"),
        Err(H1Error::InvalidTransferEncoding)
    );
    assert_eq!(
        body("Transfer-Encoding: chunked, chunked\r\n"),
        Err(H1Error::InvalidTransferEncoding)
    );
    assert_eq!(
        body("Transfer-Encoding: chunk ed\r\n"),
        Err(H1Error::InvalidTransferEncoding)
    );
}

#[test]
fn transfer_encoding_in_http_1_0_request_is_rejected() {
    let buf = b"POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n";
    assert_eq!(req_body(buf), Err(H1Error::TransferEncodingInHttp10));
}

#[test]
fn response_without_framing_is_read_until_close() {
    assert_eq!(
        res_body(b"HTTP/1.1 200 OK\r\n\r\n", Method::Get),
        Ok(BodyKind::UntilClose)
    );
}

#[test]
fn response_content_length_and_chunked() {
    assert_eq!(
        res_body(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n", Method::Get),
        Ok(BodyKind::Length(3))
    );
    assert_eq!(
        res_body(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
            Method::Get
        ),
        Ok(BodyKind::Chunked)
    );
}

#[test]
fn a_response_in_a_coding_that_nobody_undoes_is_an_error() {
    for codings in ["gzip", "gzip, chunked", "chunked, gzip", "identity"] {
        let head = format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: {codings}\r\n\r\n");
        assert_eq!(res_body(head.as_bytes(), Method::Get), Err(H1Error::UnsupportedTransferEncoding), "{codings}");
        assert_eq!(res_body(head.as_bytes(), Method::Head), Ok(BodyKind::None), "{codings}");
    }
    assert_eq!(res_body(b"HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", Method::Get), Err(H1Error::TransferEncodingInHttp10));
}

#[test]
fn response_transfer_encoding_wins_over_content_length() {
    assert_eq!(
        res_body(
            b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n",
            Method::Get
        ),
        Ok(BodyKind::Chunked)
    );
}

#[test]
fn response_has_no_body_for_head_informational_204_304() {
    assert_eq!(
        res_body(
            b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n",
            Method::Head
        ),
        Ok(BodyKind::None)
    );
    assert_eq!(
        res_body(b"HTTP/1.1 100 Continue\r\n\r\n", Method::Post),
        Ok(BodyKind::None)
    );
    assert_eq!(
        res_body(b"HTTP/1.1 103 Early\r\n\r\n", Method::Get),
        Ok(BodyKind::None)
    );
    assert_eq!(
        res_body(b"HTTP/1.1 204 No Content\r\n\r\n", Method::Get),
        Ok(BodyKind::None)
    );
    assert_eq!(
        res_body(
            b"HTTP/1.1 304 Not Modified\r\nContent-Length: 9\r\n\r\n",
            Method::Get
        ),
        Ok(BodyKind::None)
    );
}

#[test]
fn successful_connect_response_has_no_body() {
    assert_eq!(
        res_body(b"HTTP/1.1 200 OK\r\n\r\n", Method::Connect),
        Ok(BodyKind::None)
    );
    assert_eq!(
        res_body(b"HTTP/1.1 407 X\r\n\r\n", Method::Connect),
        Ok(BodyKind::UntilClose)
    );
}

#[test]
fn response_body_still_validates_content_length() {
    assert_eq!(
        res_body(
            b"HTTP/1.1 204 No Content\r\nContent-Length: 1, 2\r\n\r\n",
            Method::Get
        ),
        Err(H1Error::ConflictingContentLength)
    );
}
