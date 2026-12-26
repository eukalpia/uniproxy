use super::*;
use crate::error::{ErrorCode, ErrorKind};

fn check(kind: MessageKind, fields: &[(&str, &str)]) -> Result<(), H2Error> {
    validate_fields(
        7,
        kind,
        fields.iter().map(|(n, v)| (n.as_bytes(), v.as_bytes())),
    )
}

fn req<'a>(extra: &[(&'a str, &'a str)]) -> Vec<(&'a str, &'a str)> {
    let mut v = vec![
        (":method", "GET"),
        (":scheme", "https"),
        (":path", "/"),
        (":authority", "example.com"),
    ];
    v.extend(extra.iter().copied());
    v
}

fn assert_malformed(kind: MessageKind, fields: &[(&str, &str)]) {
    let e = check(kind, fields).expect_err(&format!("should be malformed: {fields:?}"));
    assert_eq!(e, H2Error::stream(7, ErrorCode::PROTOCOL_ERROR));
    assert_eq!(e.kind, ErrorKind::Stream(7));
}

#[test]
fn minimal_request_is_valid() {
    assert!(check(MessageKind::Request, &req(&[("accept", "*/*")])).is_ok());
}

#[test]
fn request_missing_mandatory_pseudo_headers_is_malformed() {
    for missing in [":method", ":scheme", ":path"] {
        let f: Vec<_> = req(&[])
            .into_iter()
            .filter(|(n, _)| *n != missing)
            .collect();
        assert_malformed(MessageKind::Request, &f);
    }
}

#[test]
fn authority_is_optional_for_requests() {
    let f = [(":method", "GET"), (":scheme", "https"), (":path", "/")];
    assert!(check(MessageKind::Request, &f).is_ok());
}

#[test]
fn pseudo_header_after_regular_field_is_malformed() {
    assert_malformed(
        MessageKind::Request,
        &[
            (":method", "GET"),
            ("accept", "*"),
            (":scheme", "https"),
            (":path", "/"),
        ],
    );
}

#[test]
fn duplicate_pseudo_header_is_malformed() {
    assert_malformed(MessageKind::Request, &req(&[(":path", "/other")]));
}

#[test]
fn unknown_pseudo_header_is_malformed() {
    assert_malformed(MessageKind::Request, &req(&[(":protocol", "websocket")]));
}

#[test]
fn extended_connect_names_everything_a_request_does() {
    let all = [(":method", "CONNECT"), (":protocol", "websocket"), (":scheme", "https"), (":path", "/chat"), (":authority", "example.com")];
    assert!(check(MessageKind::ExtendedConnect, &all).is_ok());
    assert!(check(MessageKind::ExtendedConnect, &[&all[..], &[("host", "example.com")]].concat()).is_ok());
    for missing in 0..all.len() {
        let mut some = all.to_vec();
        some.remove(missing);
        assert_malformed(MessageKind::ExtendedConnect, &some);
    }
    assert_malformed(MessageKind::ExtendedConnect, &[&all[..], &[("host", "other.com")]].concat());
    for bad in ["", "web socket", "websocket,h2c", "a\u{e9}"] {
        assert_malformed(MessageKind::ExtendedConnect, &[&[(":protocol", bad)], &[all[0], all[2], all[3], all[4]][..]].concat());
    }
    // Only a CONNECT can ask for a protocol.
    assert_malformed(MessageKind::ExtendedConnect, &req(&[(":protocol", "websocket")]));
    assert_malformed(MessageKind::ConnectRequest, &all);
    assert_malformed(MessageKind::Response, &[(":status", "200"), (":protocol", "websocket")]);
}

#[test]
fn response_pseudo_in_request_and_request_pseudo_in_response_are_malformed() {
    assert_malformed(MessageKind::Request, &req(&[(":status", "200")]));
    assert_malformed(MessageKind::Response, &[(":status", "200"), (":path", "/")]);
}

#[test]
fn response_requires_three_digit_status() {
    assert!(
        check(
            MessageKind::Response,
            &[(":status", "204"), ("server", "x")]
        )
        .is_ok()
    );
    assert_malformed(MessageKind::Response, &[("server", "x")]);
    assert_malformed(MessageKind::Response, &[(":status", "20")]);
    assert_malformed(MessageKind::Response, &[(":status", "2000")]);
    assert_malformed(MessageKind::Response, &[(":status", "abc")]);
}

#[test]
fn trailers_must_not_carry_pseudo_headers() {
    assert!(check(MessageKind::Trailers, &[("x-checksum", "abc")]).is_ok());
    assert_malformed(MessageKind::Trailers, &[(":status", "200")]);
}

#[test]
fn uppercase_field_name_is_malformed() {
    assert_malformed(MessageKind::Request, &req(&[("Accept", "*")]));
}

#[test]
fn field_name_with_invalid_characters_is_malformed() {
    assert_malformed(MessageKind::Request, &req(&[("bad name", "x")]));
    assert_malformed(MessageKind::Request, &req(&[("bad\tname", "x")]));
    assert_malformed(MessageKind::Request, &req(&[("x\x7f", "x")]));
    assert_malformed(MessageKind::Request, &req(&[("", "x")]));
}

#[test]
fn colon_is_allowed_only_as_first_character_of_pseudo_name() {
    assert_malformed(MessageKind::Request, &req(&[("x:y", "z")]));
    assert_malformed(MessageKind::Request, &req(&[("::x", "z")]));
    assert_malformed(MessageKind::Request, &req(&[(":", "z")]));
}

#[test]
fn field_value_must_not_contain_nul_lf_cr() {
    assert_malformed(MessageKind::Request, &req(&[("x-a", "a\0b")]));
    assert_malformed(MessageKind::Request, &req(&[("x-a", "a\nb")]));
    assert_malformed(MessageKind::Request, &req(&[("x-a", "a\rb")]));
}

#[test]
fn field_value_must_not_start_or_end_with_space_or_tab() {
    assert_malformed(MessageKind::Request, &req(&[("x-a", " a")]));
    assert_malformed(MessageKind::Request, &req(&[("x-a", "a\t")]));
    assert!(check(MessageKind::Request, &req(&[("x-a", "")])).is_ok());
    assert!(check(MessageKind::Request, &req(&[("x-a", "a b")])).is_ok());
}

#[test]
fn connection_specific_fields_are_malformed() {
    for name in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "transfer-encoding",
        "upgrade",
    ] {
        assert_malformed(MessageKind::Request, &req(&[(name, "x")]));
        assert_malformed(MessageKind::Response, &[(":status", "200"), (name, "x")]);
    }
}

#[test]
fn te_may_only_be_trailers() {
    assert!(check(MessageKind::Request, &req(&[("te", "trailers")])).is_ok());
    assert_malformed(MessageKind::Request, &req(&[("te", "gzip")]));
    assert_malformed(MessageKind::Request, &req(&[("te", "trailers, gzip")]));
}

#[test]
fn connect_request_has_only_method_and_authority() {
    let ok = [(":method", "CONNECT"), (":authority", "example.com:443")];
    assert!(check(MessageKind::ConnectRequest, &ok).is_ok());
    assert_malformed(
        MessageKind::ConnectRequest,
        &[
            (":method", "CONNECT"),
            (":scheme", "https"),
            (":authority", "a:443"),
        ],
    );
    assert_malformed(
        MessageKind::ConnectRequest,
        &[
            (":method", "CONNECT"),
            (":path", "/"),
            (":authority", "a:443"),
        ],
    );
    assert_malformed(MessageKind::ConnectRequest, &[(":method", "CONNECT")]);
}

#[test]
fn ordinary_request_with_connect_method_is_checked_as_ordinary() {
    // A CONNECT method sent with the ordinary kind still needs :scheme and :path.
    assert_malformed(
        MessageKind::Request,
        &[(":method", "CONNECT"), (":authority", "a:443")],
    );
}

#[test]
fn path_must_be_non_empty_and_absolute_or_asterisk() {
    assert_malformed(
        MessageKind::Request,
        &[(":method", "GET"), (":scheme", "https"), (":path", "")],
    );
    assert_malformed(
        MessageKind::Request,
        &[
            (":method", "GET"),
            (":scheme", "https"),
            (":path", "index.html"),
        ],
    );
    assert!(
        check(
            MessageKind::Request,
            &[(":method", "OPTIONS"), (":scheme", "https"), (":path", "*")]
        )
        .is_ok()
    );
    assert!(
        check(
            MessageKind::Request,
            &[
                (":method", "GET"),
                (":scheme", "https"),
                (":path", "/a?b=c")
            ]
        )
        .is_ok()
    );
}

#[test]
fn host_must_match_authority_when_both_present() {
    assert!(check(MessageKind::Request, &req(&[("host", "example.com")])).is_ok());
    assert_malformed(MessageKind::Request, &req(&[("host", "evil.com")]));
}

#[test]
fn repeated_regular_fields_are_allowed() {
    assert!(
        check(
            MessageKind::Request,
            &req(&[("cookie", "a=1"), ("cookie", "b=2")])
        )
        .is_ok()
    );
}

#[test]
fn asterisk_path_is_only_allowed_for_options() {
    assert!(
        check(
            MessageKind::Request,
            &[(":method", "OPTIONS"), (":scheme", "https"), (":path", "*")]
        )
        .is_ok()
    );
    assert_malformed(
        MessageKind::Request,
        &[(":method", "GET"), (":scheme", "https"), (":path", "*")],
    );
    assert_malformed(
        MessageKind::Request,
        &[(":path", "*"), (":scheme", "https"), (":method", "POST")],
    );
    assert_malformed(
        MessageKind::ExtendedConnect,
        &[
            (":method", "CONNECT"),
            (":protocol", "websocket"),
            (":scheme", "https"),
            (":path", "*"),
            (":authority", "example.com"),
        ],
    );
}

#[test]
fn authority_and_host_must_be_valid_hosts() {
    for ok in ["example.com", "example.com:8443", "127.0.0.1", "[::1]", "[2001:db8::1]:443"] {
        let with_auth = [
            (":method", "GET"),
            (":scheme", "https"),
            (":path", "/"),
            (":authority", ok),
        ];
        assert!(check(MessageKind::Request, &with_auth).is_ok(), "rejected :authority {ok}");
        let with_host = [
            (":method", "GET"),
            (":scheme", "https"),
            (":path", "/"),
            ("host", ok),
        ];
        assert!(check(MessageKind::Request, &with_host).is_ok(), "rejected host {ok}");
    }
    for bad in [
        "",
        "user@example.com",
        "example.com evil",
        "example.com\tevil",
        "example.com/path",
        "example.com:99999",
        "example.com:",
        "example.com:abc",
        "[::1",
        "[dead.beef]",
        "[:::]",
        "::1",
    ] {
        let with_auth = [
            (":method", "GET"),
            (":scheme", "https"),
            (":path", "/"),
            (":authority", bad),
        ];
        assert_malformed(MessageKind::Request, &with_auth);
        if !bad.is_empty() {
            let with_host = [
                (":method", "GET"),
                (":scheme", "https"),
                (":path", "/"),
                ("host", bad),
            ];
            assert_malformed(MessageKind::Request, &with_host);
        }
    }
}

#[test]
fn connect_authority_requires_port_and_host_agreement() {
    assert!(
        check(
            MessageKind::ConnectRequest,
            &[(":method", "CONNECT"), (":authority", "[::1]:443"), ("host", "[::1]:443")]
        )
        .is_ok()
    );
    assert_malformed(
        MessageKind::ConnectRequest,
        &[(":method", "CONNECT"), (":authority", "")],
    );
    assert_malformed(
        MessageKind::ConnectRequest,
        &[(":method", "CONNECT"), (":authority", "example.com")],
    );
    assert_malformed(
        MessageKind::ConnectRequest,
        &[(":method", "CONNECT"), (":authority", "user@example.com:443")],
    );
    assert_malformed(
        MessageKind::ConnectRequest,
        &[
            (":method", "CONNECT"),
            (":authority", "a.example:443"),
            ("host", "b.example:443"),
        ],
    );
}

#[test]
fn te_is_only_allowed_in_requests() {
    assert_malformed(
        MessageKind::Response,
        &[(":status", "200"), ("te", "trailers")],
    );
    assert_malformed(MessageKind::Trailers, &[("te", "trailers")]);
}
