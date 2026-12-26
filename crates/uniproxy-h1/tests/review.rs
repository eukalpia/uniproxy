//! Adversarial cases added in review: routing confusion and classic smuggling inputs.

use uniproxy_h1::{BodyKind, ChunkedDecoder, H1Error, Header, Limits, Status, parse_request, request_body};

fn parse(buf: &[u8]) -> Result<BodyKind, H1Error> {
    let mut h = [Header { name: b"", value: b"" }; 101];
    match parse_request(buf, &Limits::default(), &mut h)? {
        Status::Complete { value, .. } => request_body(&value),
        Status::Partial => panic!("partial: {}", String::from_utf8_lossy(buf)),
    }
}

fn with_host(host: &str) -> Result<BodyKind, H1Error> {
    parse(format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes())
}

#[test]
fn host_values_that_confuse_routing_are_rejected() {
    for bad in [
        "evil.com, good.com",
        "evil.com good.com",
        "user@evil.com",
        "evil.com/path",
        "evil.com\\x",
        "evil.com:99999",
        "evil.com:",
        "evil.com:8a",
        "[::1",
        "[dead.beef]",
        "[:::]",
        "[1.2.3.4]",
        "::1",
        "a;b",
        "evil.com?x",
        "evil.com#x",
        "%65vil.com",
    ] {
        assert_eq!(with_host(bad), Err(H1Error::InvalidHost), "accepted Host: {bad}");
    }
}

#[test]
fn malformed_connect_authorities_are_rejected() {
    for bad in [
        "CONNECT [bad:443 HTTP/1.1\r\nHost: a\r\n\r\n",
        "CONNECT [dead.beef]:443 HTTP/1.1\r\nHost: a\r\n\r\n",
        "CONNECT a,b:443 HTTP/1.1\r\nHost: a\r\n\r\n",
        "CONNECT %2f:443 HTTP/1.1\r\nHost: a\r\n\r\n",
    ] {
        assert_eq!(parse(bad.as_bytes()), Err(H1Error::InvalidTarget), "accepted {bad}");
    }
}

#[test]
fn ordinary_host_values_are_accepted() {
    for ok in ["example.com", "EXAMPLE.com:8080", "127.0.0.1", "[::1]:443", "[2001:db8::1]", "a-b_c~d.test", ""] {
        assert_eq!(with_host(ok), Ok(BodyKind::None), "rejected Host: {ok}");
    }
}

#[test]
fn absolute_form_with_userinfo_is_rejected() {
    let r = parse(b"GET http://user@evil.com/ HTTP/1.1\r\nHost: good.com\r\n\r\n");
    assert_eq!(r, Err(H1Error::InvalidTarget));
}

#[test]
fn classic_smuggling_inputs_are_rejected() {
    let cases: &[&[u8]] = &[
        b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: x\r\n\r\n",
        b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding : chunked\r\n\r\n",
        b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: \x0bchunked\r\n\r\n",
        b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n",
        b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 0x10\r\n\r\n",
        b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4 4\r\n\r\n",
        b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nContent-Length: 5\r\n\r\n",
        b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\n\r\n",
        b"POST / HTTP/1.1\r\nHost: a\r\nX: y\r\n Transfer-Encoding: chunked\r\n\r\n",
        b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chun\x00ked\r\n\r\n",
    ];
    for c in cases {
        assert!(parse(c).is_err(), "accepted: {:?}", String::from_utf8_lossy(c));
    }
}

#[test]
fn chunk_sizes_other_parsers_misread_are_rejected() {
    for bad in [&b"0x5\r\n"[..], b"-1\r\n", b" 5\r\n", b"+5\r\n", b"5\n", b"\r\n"] {
        let mut d = ChunkedDecoder::new(Limits::default());
        assert!(d.decode(bad).is_err(), "accepted chunk line {:?}", String::from_utf8_lossy(bad));
    }
}

// ---- added after differential testing against HAProxy ----

#[test]
fn chunk_sizes_beyond_i64_are_rejected() {
    for bad in [&b"FFFFFFFFFFFFFFFF\r\n"[..], b"fffffffffffffffe\r\n", b"8000000000000000\r\n"] {
        let mut d = ChunkedDecoder::new(Limits::default());
        assert!(d.decode(bad).is_err(), "accepted {:?}", String::from_utf8_lossy(bad));
    }
    let mut d = ChunkedDecoder::new(Limits::default());
    assert!(d.decode(b"7fffffffffffffff\r\n").is_ok());
}

#[test]
fn header_names_of_256_bytes_are_rejected_by_default() {
    // CVE-2021-40346 class: an 8-bit length would wrap to 0 at 256.
    let name = "X".repeat(242) + "Content-Length"; // 256 bytes
    let req = format!("POST / HTTP/1.1\r\nHost: a\r\n{name}: 5\r\n\r\nhello");
    assert!(parse(req.as_bytes()).is_err());
    let ok = format!("POST / HTTP/1.1\r\nHost: a\r\n{}: 5\r\n\r\n", "Y".repeat(255));
    assert!(parse(ok.as_bytes()).is_ok());
}
