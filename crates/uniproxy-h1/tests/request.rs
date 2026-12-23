//! Request-line and header-field rules.
use crate::common;

use common::{req_err, req_err_with, req_is_partial};
use uniproxy_h1::{H1Error, Header, Limits, Method, Status, Version, parse_request};

fn ok_req(buf: &[u8]) -> (Method<'_>, &[u8], Version, usize, usize) {
    let mut hs = vec![Header::default(); 128];
    match parse_request(buf, &Limits::default(), &mut hs) {
        Ok(Status::Complete { value, head_len }) => (
            value.method,
            value.target,
            value.version,
            head_len,
            value.headers.len(),
        ),
        other => panic!("expected Complete, got {other:?}"),
    }
}

#[test]
fn parses_simple_get_and_reports_head_len() {
    let buf = b"GET /index.html?x=1 HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\n\r\nBODY";
    let (method, target, version, head_len, nh) = ok_req(buf);
    assert_eq!(method, Method::Get);
    assert_eq!(target, b"/index.html?x=1");
    assert_eq!(version, Version::Http11);
    assert_eq!(nh, 2);
    assert_eq!(
        &buf[head_len..],
        b"BODY",
        "head_len must stop after the blank line"
    );
}

#[test]
fn parses_all_known_methods() {
    let cases: [(&str, Method<'static>); 9] = [
        ("GET", Method::Get),
        ("HEAD", Method::Head),
        ("POST", Method::Post),
        ("PUT", Method::Put),
        ("DELETE", Method::Delete),
        ("OPTIONS", Method::Options),
        ("TRACE", Method::Trace),
        ("PATCH", Method::Patch),
        ("CONNECT", Method::Connect),
    ];
    for (text, expected) in cases {
        // CONNECT takes authority-form. Every other method here takes origin-form.
        let target = if text == "CONNECT" {
            "example.com:443"
        } else {
            "/"
        };
        let line = format!("{text} {target} HTTP/1.1\r\nHost: a\r\n\r\n");
        let (method, ..) = ok_req(line.as_bytes());
        assert_eq!(method, expected, "method {text}");
    }
}

#[test]
fn unknown_method_token_is_kept_as_other() {
    let (method, ..) = ok_req(b"PURGE / HTTP/1.1\r\nHost: a\r\n\r\n");
    assert_eq!(method, Method::Other(b"PURGE"));
}

#[test]
fn method_match_is_case_sensitive() {
    let (method, ..) = ok_req(b"get / HTTP/1.1\r\nHost: a\r\n\r\n");
    assert_eq!(method, Method::Other(b"get"));
}

#[test]
fn method_with_non_tchar_is_rejected() {
    assert_eq!(
        req_err(b"G\"T / HTTP/1.1\r\nHost: a\r\n\r\n"),
        H1Error::InvalidMethod
    );
}

#[test]
fn empty_method_is_rejected() {
    assert_eq!(
        req_err(b" / HTTP/1.1\r\nHost: a\r\n\r\n"),
        H1Error::InvalidMethod
    );
}

#[test]
fn request_line_without_two_spaces_is_malformed() {
    assert_eq!(
        req_err(b"GET/HTTP/1.1\r\nHost: a\r\n\r\n"),
        H1Error::MalformedRequestLine
    );
    assert_eq!(
        req_err(b"GET /HTTP/1.1\r\nHost: a\r\n\r\n"),
        H1Error::MalformedRequestLine
    );
}

#[test]
fn extra_token_in_request_line_is_malformed() {
    assert_eq!(
        req_err(b"GET /a b HTTP/1.1\r\nHost: a\r\n\r\n"),
        H1Error::MalformedRequestLine
    );
}

#[test]
fn double_space_before_target_is_rejected() {
    assert_eq!(
        req_err(b"GET  / HTTP/1.1\r\nHost: a\r\n\r\n"),
        H1Error::InvalidTarget
    );
}

#[test]
fn origin_form_target_must_start_with_slash() {
    assert_eq!(
        req_err(b"GET index HTTP/1.1\r\nHost: a\r\n\r\n"),
        H1Error::InvalidTarget
    );
}

#[test]
fn control_char_in_target_is_rejected() {
    assert_eq!(
        req_err(b"GET /a\x01b HTTP/1.1\r\nHost: a\r\n\r\n"),
        H1Error::InvalidTarget
    );
}

#[test]
fn non_ascii_in_target_is_rejected() {
    let buf = "GET /\u{e9} HTTP/1.1\r\nHost: a\r\n\r\n".as_bytes();
    assert_eq!(req_err(buf), H1Error::InvalidTarget);
}

#[test]
fn absolute_form_is_accepted() {
    let (method, target, ..) =
        ok_req(b"GET http://example.com/a?b HTTP/1.1\r\nHost: example.com\r\n\r\n");
    assert_eq!(method, Method::Get);
    assert_eq!(target, b"http://example.com/a?b");
}

#[test]
fn absolute_form_needs_a_scheme_and_authority() {
    assert_eq!(
        req_err(b"GET http:/x HTTP/1.1\r\nHost: a\r\n\r\n"),
        H1Error::InvalidTarget
    );
    assert_eq!(
        req_err(b"GET http:///x HTTP/1.1\r\nHost: a\r\n\r\n"),
        H1Error::InvalidTarget
    );
    // Four tokens on the request line is a malformed request line, not a target error.
    assert_eq!(
        req_err(b"GET ht tp://x HTTP/1.1\r\nHost: a\r\n\r\n"),
        H1Error::MalformedRequestLine
    );
}

#[test]
fn authority_form_is_accepted_for_connect() {
    let (method, target, ..) =
        ok_req(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n");
    assert_eq!(method, Method::Connect);
    assert_eq!(target, b"example.com:443");
    let (_, target, ..) = ok_req(b"CONNECT [::1]:8443 HTTP/1.1\r\nHost: a\r\n\r\n");
    assert_eq!(target, b"[::1]:8443");
}

#[test]
fn authority_form_is_rejected_for_other_methods() {
    assert_eq!(
        req_err(b"GET example.com:443 HTTP/1.1\r\nHost: a\r\n\r\n"),
        H1Error::InvalidTarget
    );
}

#[test]
fn connect_requires_authority_form() {
    assert_eq!(
        req_err(b"CONNECT / HTTP/1.1\r\nHost: a\r\n\r\n"),
        H1Error::InvalidTarget
    );
    assert_eq!(
        req_err(b"CONNECT http://a/ HTTP/1.1\r\nHost: a\r\n\r\n"),
        H1Error::InvalidTarget
    );
}

#[test]
fn authority_needs_a_valid_port() {
    assert_eq!(
        req_err(b"CONNECT example.com HTTP/1.1\r\nHost: a\r\n\r\n"),
        H1Error::InvalidTarget
    );
    assert_eq!(
        req_err(b"CONNECT example.com: HTTP/1.1\r\nHost: a\r\n\r\n"),
        H1Error::InvalidTarget
    );
    assert_eq!(
        req_err(b"CONNECT example.com:99999 HTTP/1.1\r\nHost: a\r\n\r\n"),
        H1Error::InvalidTarget
    );
}

#[test]
fn asterisk_form_only_for_options() {
    let (method, target, ..) = ok_req(b"OPTIONS * HTTP/1.1\r\nHost: a\r\n\r\n");
    assert_eq!(method, Method::Options);
    assert_eq!(target, b"*");
    assert_eq!(
        req_err(b"GET * HTTP/1.1\r\nHost: a\r\n\r\n"),
        H1Error::InvalidTarget
    );
}

#[test]
fn fragment_in_target_is_rejected() {
    assert_eq!(
        req_err(b"GET /index.html#.png HTTP/1.1\r\nHost: a\r\n\r\n"),
        H1Error::InvalidTarget
    );
    assert_eq!(
        req_err(b"GET http://a/x#y HTTP/1.1\r\nHost: a\r\n\r\n"),
        H1Error::InvalidTarget
    );
}

#[test]
fn target_longer_than_limit_is_rejected() {
    let limits = Limits {
        max_target_len: 4,
        ..Limits::default()
    };
    let ok = b"GET /abc HTTP/1.1\r\nHost: a\r\n\r\n";
    let (_, target, ..) = ok_req(ok);
    assert_eq!(target.len(), 4);
    assert_eq!(
        req_err_with(b"GET /abcd HTTP/1.1\r\nHost: a\r\n\r\n", &limits, 8),
        H1Error::TargetTooLong
    );
}

#[test]
fn http_1_0_and_1_1_are_accepted() {
    assert_eq!(ok_req(b"GET / HTTP/1.0\r\n\r\n").2, Version::Http10);
    assert_eq!(
        ok_req(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n").2,
        Version::Http11
    );
}

#[test]
fn unsupported_version_is_505() {
    let err = req_err(b"GET / HTTP/2.0\r\nHost: a\r\n\r\n");
    assert_eq!(err, H1Error::VersionNotSupported);
    assert_eq!(err.status_code(), 505);
    assert_eq!(
        req_err(b"GET / HTTP/1.2\r\nHost: a\r\n\r\n"),
        H1Error::VersionNotSupported
    );
}

#[test]
fn any_version_other_than_1_0_or_1_1_is_not_supported() {
    for line in [
        &b"GET / HTTX/1.1"[..],
        b"GET / http/1.1",
        b"GET / HTTP/1.1x",
    ] {
        let buf = [line, b"\r\nHost: a\r\n\r\n"].concat();
        assert_eq!(req_err(&buf), H1Error::VersionNotSupported);
    }
}

#[test]
fn one_leading_crlf_is_tolerated_and_counted_in_head_len() {
    let buf = b"\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n";
    let (_, _, _, head_len, _) = ok_req(buf);
    assert_eq!(head_len, buf.len());
}

#[test]
fn two_leading_crlfs_are_rejected() {
    assert_eq!(
        req_err(b"\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n"),
        H1Error::MalformedRequestLine
    );
}

#[test]
fn bare_lf_in_request_line_is_rejected() {
    assert_eq!(req_err(b"GET / HTTP/1.1\nHost: a\r\n\r\n"), H1Error::BareLf);
    assert_eq!(
        req_err(b"\nGET / HTTP/1.1\r\nHost: a\r\n\r\n"),
        H1Error::BareLf
    );
}

#[test]
fn bare_cr_in_request_line_is_rejected() {
    assert_eq!(
        req_err(b"GET /\rx HTTP/1.1\r\nHost: a\r\n\r\n"),
        H1Error::BareCr
    );
}

#[test]
fn bare_cr_and_lf_in_fields_are_rejected() {
    assert_eq!(
        req_err(b"GET / HTTP/1.1\r\nHost: a\rX: b\r\n\r\n"),
        H1Error::BareCr
    );
    assert_eq!(
        req_err(b"GET / HTTP/1.1\r\nHost: a\nX: b\r\n\r\n"),
        H1Error::BareLf
    );
    assert_eq!(
        req_err(b"GET / HTTP/1.1\r\nHost: a\r\n\r\r\n"),
        H1Error::BareCr
    );
}

#[test]
fn obs_fold_is_rejected() {
    let buf = b"GET / HTTP/1.1\r\nHost: a\r\nX: one\r\n two\r\n\r\n";
    assert_eq!(req_err(buf), H1Error::ObsFold);
    let buf = b"GET / HTTP/1.1\r\nHost: a\r\n\tX: one\r\n\r\n";
    assert_eq!(req_err(buf), H1Error::ObsFold);
}

#[test]
fn whitespace_before_colon_is_rejected() {
    assert_eq!(
        req_err(b"GET / HTTP/1.1\r\nHost : a\r\n\r\n"),
        H1Error::WhitespaceBeforeColon
    );
    assert_eq!(
        req_err(b"GET / HTTP/1.1\r\nHost\t: a\r\n\r\n"),
        H1Error::WhitespaceBeforeColon
    );
}

#[test]
fn header_without_colon_is_rejected() {
    assert_eq!(
        req_err(b"GET / HTTP/1.1\r\nHost a\r\n\r\n"),
        H1Error::MissingColon
    );
}

#[test]
fn empty_header_name_is_rejected() {
    assert_eq!(
        req_err(b"GET / HTTP/1.1\r\nHost: a\r\n: x\r\n\r\n"),
        H1Error::EmptyHeaderName
    );
}

#[test]
fn invalid_header_name_byte_is_rejected() {
    assert_eq!(
        req_err(b"GET / HTTP/1.1\r\nHo(st: a\r\n\r\n"),
        H1Error::InvalidHeaderName
    );
    assert_eq!(
        req_err(b"GET / HTTP/1.1\r\nHost\x01: a\r\n\r\n"),
        H1Error::InvalidHeaderName
    );
}

#[test]
fn tchar_punctuation_is_allowed_in_names() {
    let buf = b"GET / HTTP/1.1\r\nHost: a\r\nX-a.b_c!#$%&'*+^`|~: v\r\n\r\n";
    let mut hs = vec![Header::default(); 8];
    match parse_request(buf, &Limits::default(), &mut hs).unwrap() {
        Status::Complete { value, .. } => {
            assert_eq!(value.headers[1].name, b"X-a.b_c!#$%&'*+^`|~");
        }
        Status::Partial => panic!("expected Complete"),
    }
}

#[test]
fn header_value_is_trimmed_of_ows() {
    let buf = b"GET / HTTP/1.1\r\nHost: a\r\nX-Note: \t a b \t\r\n\r\n";
    let mut hs = vec![Header::default(); 8];
    match parse_request(buf, &Limits::default(), &mut hs).unwrap() {
        Status::Complete { value, .. } => assert_eq!(value.headers[1].value, b"a b"),
        Status::Partial => panic!("expected Complete"),
    }
}

#[test]
fn empty_header_value_is_allowed() {
    let buf = b"GET / HTTP/1.1\r\nHost: a\r\nX-Empty:\r\n\r\n";
    let mut hs = vec![Header::default(); 8];
    match parse_request(buf, &Limits::default(), &mut hs).unwrap() {
        Status::Complete { value, .. } => assert_eq!(value.headers[1].value, b""),
        Status::Partial => panic!("expected Complete"),
    }
}

#[test]
fn htab_is_allowed_in_values_but_other_controls_are_not() {
    let ok = b"GET / HTTP/1.1\r\nHost: a\r\nX: a\tb\r\n\r\n";
    let mut hs = vec![Header::default(); 8];
    assert!(parse_request(ok, &Limits::default(), &mut hs).is_ok());
    assert_eq!(
        req_err(b"GET / HTTP/1.1\r\nHost: a\r\nX: a\x01b\r\n\r\n"),
        H1Error::InvalidHeaderValue
    );
    assert_eq!(
        req_err(b"GET / HTTP/1.1\r\nHost: a\r\nX: a\x00b\r\n\r\n"),
        H1Error::InvalidHeaderValue
    );
    assert_eq!(
        req_err(b"GET / HTTP/1.1\r\nHost: a\r\nX: a\x7fb\r\n\r\n"),
        H1Error::InvalidHeaderValue
    );
    assert_eq!(
        req_err(b"GET / HTTP/1.1\r\nHost: a\r\nX: a\x0bb\r\n\r\n"),
        H1Error::InvalidHeaderValue
    );
}

#[test]
fn obs_text_is_allowed_in_values() {
    let buf = b"GET / HTTP/1.1\r\nHost: a\r\nX: caf\xe9\r\n\r\n";
    let mut hs = vec![Header::default(); 8];
    assert!(parse_request(buf, &Limits::default(), &mut hs).is_ok());
}

#[test]
fn field_name_length_limit_is_inclusive() {
    let name_ok = "X".repeat(255);
    let buf = format!("GET / HTTP/1.1\r\nHost: a\r\n{name_ok}: v\r\n\r\n");
    let mut hs = vec![Header::default(); 8];
    assert!(parse_request(buf.as_bytes(), &Limits::default(), &mut hs).is_ok());
    let name_bad = "X".repeat(256);
    let buf = format!("GET / HTTP/1.1\r\nHost: a\r\n{name_bad}: v\r\n\r\n");
    assert_eq!(req_err(buf.as_bytes()), H1Error::HeaderNameTooLong);
    assert_eq!(H1Error::HeaderNameTooLong.status_code(), 431);
}

#[test]
fn field_value_length_limit_is_inclusive() {
    let limits = Limits {
        max_header_value_len: 3,
        ..Limits::default()
    };
    let mut hs = vec![Header::default(); 8];
    let ok = b"GET / HTTP/1.1\r\nHost: a\r\nX: abc\r\n\r\n";
    assert!(parse_request(ok, &limits, &mut hs).is_ok());
    let bad = b"GET / HTTP/1.1\r\nHost: a\r\nX: abcd\r\n\r\n";
    assert_eq!(req_err_with(bad, &limits, 8), H1Error::HeaderValueTooLong);
}

#[test]
fn too_many_fields_is_431() {
    let limits = Limits {
        max_headers: 2,
        ..Limits::default()
    };
    let buf = b"GET / HTTP/1.1\r\nHost: a\r\nA: 1\r\nB: 2\r\n\r\n";
    let err = req_err_with(buf, &limits, 8);
    assert_eq!(err, H1Error::TooManyHeaders);
    assert_eq!(err.status_code(), 431);
}

#[test]
fn output_slice_smaller_than_field_count_is_too_many_headers() {
    // Three fields, two output slots.
    let buf = b"GET / HTTP/1.1\r\nHost: a\r\nA: 1\r\nB: 2\r\n\r\n";
    assert_eq!(
        req_err_with(buf, &Limits::default(), 2),
        H1Error::TooManyHeaders
    );
}

#[test]
fn head_larger_than_limit_is_rejected_and_exact_fit_is_accepted() {
    // "GET / HTTP/1.1\r\n" 16 + "Host: a\r\n" 9 + "\r\n" 2 = 27
    let buf = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n";
    assert_eq!(buf.len(), 27);
    let fits = Limits {
        max_head_bytes: 27,
        ..Limits::default()
    };
    let mut hs = vec![Header::default(); 8];
    assert!(parse_request(buf, &fits, &mut hs).is_ok());
    let small = Limits {
        max_head_bytes: 26,
        ..Limits::default()
    };
    assert_eq!(req_err_with(buf, &small, 8), H1Error::HeadTooLarge);
    assert_eq!(H1Error::HeadTooLarge.status_code(), 431);
}

#[test]
fn unterminated_oversized_head_is_rejected_without_waiting() {
    let limits = Limits {
        max_head_bytes: 32,
        ..Limits::default()
    };
    let mut buf = b"GET / HTTP/1.1\r\nHost: ".to_vec();
    buf.extend(std::iter::repeat_n(b'a', 30));
    assert_eq!(req_err_with(&buf, &limits, 8), H1Error::HeadTooLarge);
}

#[test]
fn missing_host_in_http_1_1_is_rejected() {
    assert_eq!(
        req_err(b"GET / HTTP/1.1\r\nAccept: */*\r\n\r\n"),
        H1Error::MissingHost
    );
}

#[test]
fn host_is_not_required_for_http_1_0() {
    assert!(ok_req_ok(b"GET / HTTP/1.0\r\nAccept: */*\r\n\r\n"));
}

#[test]
fn duplicate_host_is_rejected_case_insensitively() {
    assert_eq!(
        req_err(b"GET / HTTP/1.1\r\nHost: a\r\nhost: b\r\n\r\n"),
        H1Error::DuplicateHost
    );
}

#[test]
fn host_name_match_is_case_insensitive() {
    assert!(ok_req_ok(b"GET / HTTP/1.1\r\nHOST: a\r\n\r\n"));
}

#[test]
fn duplicate_non_host_fields_are_kept_in_order() {
    let buf = b"GET / HTTP/1.1\r\nHost: a\r\nX: 1\r\nX: 2\r\n\r\n";
    let mut hs = vec![Header::default(); 8];
    match parse_request(buf, &Limits::default(), &mut hs).unwrap() {
        Status::Complete { value, .. } => {
            assert_eq!(value.headers[1].value, b"1");
            assert_eq!(value.headers[2].value, b"2");
        }
        Status::Partial => panic!("expected Complete"),
    }
}

#[test]
fn partial_until_the_blank_line_is_complete() {
    let full = b"GET / HTTP/1.1\r\nHost: a\r\nX: 1\r\n\r\n";
    for k in 0..full.len() {
        assert!(
            req_is_partial(&full[..k]),
            "prefix of length {k} must be Partial"
        );
    }
    assert!(!req_is_partial(full));
}

#[test]
fn carriage_return_at_end_is_partial_not_an_error() {
    assert!(req_is_partial(b"GET / HTTP/1.1\r"));
    assert!(req_is_partial(b"GET / HTTP/1.1\r\nHost: a\r"));
    assert!(req_is_partial(b""));
    assert!(req_is_partial(b"\r"));
}

fn ok_req_ok(buf: &[u8]) -> bool {
    let mut hs = vec![Header::default(); 16];
    matches!(
        parse_request(buf, &Limits::default(), &mut hs),
        Ok(Status::Complete { .. })
    )
}
