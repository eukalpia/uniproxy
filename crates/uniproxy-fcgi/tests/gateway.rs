//! Requests in the wrapping of uwsgi and of SCGI, and the heads of the answers.

use std::collections::BTreeMap;

use proptest::prelude::*;
use uniproxy_fcgi::{FcgiError, Gateway, Header, HttpVersion, PathSplit, Request, Status, may_be_too_large, parse_app_head, write_gateway};

const WSGI: Gateway = Gateway::Uwsgi { modifier1: 0, modifier2: 0 };

type Vars = BTreeMap<String, String>;

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Reads a uwsgi request as its specification says: the modifiers, the variables, and what follows.
fn read_uwsgi(bytes: &[u8]) -> ([u8; 2], Vars, &[u8]) {
    let u16_at = |at: usize| usize::from(u16::from_le_bytes([bytes[at], bytes[at + 1]]));
    let end = 4 + u16_at(1);
    let (mut at, mut vars) = (4, Vars::new());
    let mut take = || {
        let len = u16_at(at);
        let part = &bytes[at + 2..at + 2 + len];
        at += 2 + len;
        text(part)
    };
    let mut read = 4;
    while read < end {
        let (name, value) = (take(), take());
        read += 4 + name.len() + value.len();
        assert!(vars.insert(name.clone(), value).is_none(), "{name} is there twice");
    }
    assert_eq!(read, end);
    ([bytes[0], bytes[3]], vars, &bytes[end..])
}

/// Reads an SCGI request as its specification says.
fn read_scgi(bytes: &[u8]) -> (Vars, &[u8]) {
    let colon = bytes.iter().position(|b| *b == b':').unwrap();
    let len: usize = text(&bytes[..colon]).parse().unwrap();
    let block = &bytes[colon + 1..colon + 1 + len];
    assert_eq!((bytes[colon + 1 + len], block.last()), (b',', Some(&0)));
    let parts: Vec<String> = block[..len - 1].split(|b| *b == 0).map(text).collect();
    assert_eq!((parts[0].as_str(), &parts[2..4]), ("CONTENT_LENGTH", &["SCGI".to_owned(), "1".to_owned()][..]));
    let mut vars = Vars::new();
    for pair in parts.chunks(2) {
        assert!(vars.insert(pair[0].clone(), pair[1].clone()).is_none(), "{} is there twice", pair[0]);
    }
    (vars, &bytes[colon + 2 + len..])
}

fn request<'a>(target: &'a [u8], path: &'a [u8], headers: &'a [Header<'a>], extra: &'a [(&'a [u8], &'a [u8])]) -> Request<'a> {
    Request {
        method: b"POST",
        target,
        version: HttpVersion::Http2,
        headers,
        client: "192.0.2.9:4711".parse().ok(),
        server: "192.0.2.1:443".parse().ok(),
        tls: true,
        content_length: 7,
        remote_user: None,
        path,
        split: None,
        extra,
    }
}

fn header<'a>(name: &'a str, value: &'a str) -> Header<'a> {
    Header { name: name.as_bytes(), value: value.as_bytes() }
}

#[test]
fn both_have_the_variables_that_wsgi_wants() {
    let headers = [header("Host", "a.test:8443"), header("X-Foo", "1"), header("x_foo", "2"), header("Authorization", "Bearer t"), header("Proxy", "evil"), header("Connection", "close"), header("Content-Type", "text/plain")];
    let extra: [(&[u8], &[u8]); 2] = [(b"UWSGI_SCHEME", b"https"), (b"EMPTY", b"")];
    let mut req = request(b"/app/a%20b?x=1", b"/app/a b", &headers, &extra);
    req.split = Some(PathSplit { script: 0..4, info: Some(4..8) });
    let (mut a, mut b) = (b"before".to_vec(), Vec::new());
    write_gateway(&mut a, Gateway::Uwsgi { modifier1: 30, modifier2: 2 }, &req).unwrap();
    write_gateway(&mut b, Gateway::Scgi, &req).unwrap();
    a.extend_from_slice(b"content");
    b.extend_from_slice(b"content");
    let (modifiers, uwsgi, body) = read_uwsgi(a.strip_prefix(b"before").unwrap());
    let (mut scgi, scgi_body) = read_scgi(&b);
    assert_eq!((modifiers, body, scgi_body), ([30, 2], &b"content"[..], &b"content"[..]));
    assert_eq!(scgi.remove("SCGI").as_deref(), Some("1"));
    assert_eq!(uwsgi, scgi);
    let want = [
        ("AUTHORIZATION_IS_PASSED", ""),
        ("CONTENT_LENGTH", "7"),
        ("CONTENT_TYPE", "text/plain"),
        ("HTTPS", "on"),
        ("HTTP_AUTHORIZATION", "Bearer t"),
        ("HTTP_HOST", "a.test:8443"),
        ("HTTP_X_FOO", "1, 2"),
        ("PATH_INFO", "/a b"),
        ("QUERY_STRING", "x=1"),
        ("REMOTE_ADDR", "192.0.2.9"),
        ("REMOTE_PORT", "4711"),
        ("REQUEST_METHOD", "POST"),
        ("REQUEST_SCHEME", "https"),
        ("REQUEST_URI", "/app/a%20b?x=1"),
        ("SCRIPT_NAME", "/app"),
        ("SERVER_NAME", "a.test"),
        ("SERVER_PORT", "443"),
        ("SERVER_PROTOCOL", "HTTP/2.0"),
        ("SERVER_SOFTWARE", "UniProxy"),
        ("UWSGI_SCHEME", "https"),
    ];
    let want: Vars = want.into_iter().skip(1).map(|(n, v)| (n.to_owned(), v.to_owned())).collect();
    assert_eq!(uwsgi, want);
}

#[test]
fn an_application_that_is_not_mounted_has_the_whole_path() {
    let mut out = Vec::new();
    write_gateway(&mut out, Gateway::Scgi, &request(b"/a", b"/a", &[], &[])).unwrap();
    let vars = read_scgi(&out).0;
    assert_eq!((vars["SCRIPT_NAME"].as_str(), vars["PATH_INFO"].as_str(), vars["QUERY_STRING"].as_str()), ("", "/a", ""));
    assert_eq!(vars["SERVER_NAME"], "192.0.2.1");
}

#[test]
fn what_uwsgi_cannot_carry_is_refused_whole() {
    let fits = "x".repeat(60_000);
    let long = "x".repeat(65_300);
    let longer = "x".repeat(70_000);
    let half = "y".repeat(40_000);
    for (headers, good) in [
        (vec![header("a", &fits)], true),
        (vec![header("a", &long)], false),
        (vec![header("a", &longer)], false),
        (vec![header("a", &half), header("b", &half)], false),
    ] {
        let req = request(b"/", b"/", &headers, &[]);
        let mut out = b"kept".to_vec();
        let wrote = write_gateway(&mut out, WSGI, &req);
        assert_eq!(wrote, if good { Ok(()) } else { Err(FcgiError::TooLarge) });
        assert_eq!(out == b"kept", !good);
        out.clear();
        assert_eq!(write_gateway(&mut out, Gateway::Scgi, &req), Ok(()), "SCGI has no such limit");
        assert!(may_be_too_large(headers.iter().map(|h| h.value.len()).sum()));
    }
}

#[test]
fn the_framing_is_nobody_elses() {
    let bad: [(&[u8], &[u8]); 5] = [(b"CONTENT_LENGTH", b"0"), (b"content-length", b"0"), (b"SCGI", b"2"), (b"A", b"b\0c"), (b"", b"x")];
    for extra in bad {
        for how in [WSGI, Gateway::Scgi] {
            let mut out = Vec::new();
            let refused = write_gateway(&mut out, how, &request(b"/", b"/", &[], &[extra]));
            assert_eq!((refused, out.len()), (Err(FcgiError::BadField), 0), "{extra:?}");
        }
    }
    let with_nul = [Header { name: b"a", value: b"b\0CONTENT_LENGTH\09" }];
    for how in [WSGI, Gateway::Scgi] {
        assert!(write_gateway(&mut Vec::new(), how, &request(b"/", b"/", &with_nul, &[])).is_err());
        assert!(write_gateway(&mut Vec::new(), how, &request(b"/", b"/a/../b", &[], &[])).is_err());
    }
}

/// A path that a parameter gives is checked like that of a request, however the parameter is written.
#[test]
fn a_given_path_leads_nowhere_else() {
    for how in [WSGI, Gateway::Scgi] {
        for name in ["SCRIPT_NAME", "PATH_INFO", "Script-Name", "path.info"] {
            let told = |value: &str| write_gateway(&mut Vec::new(), how, &request(b"/", b"/", &[], &[(name.as_bytes(), value.as_bytes())]));
            assert_eq!(["/app", "", "/a/../b", "a", "/a\tb"].map(told), [Ok(()), Ok(()), Err(FcgiError::BadPath), Err(FcgiError::BadPath), Err(FcgiError::BadPath)], "{name}");
        }
        for (user, good) in [(&b"anna"[..], true), ("\u{430}".as_bytes(), true), (b"a\0HTTPS\0on", false), (b"a\nb", false)] {
            let req = Request { remote_user: Some(user), ..request(b"/", b"/", &[], &[]) };
            assert_eq!(write_gateway(&mut Vec::new(), how, &req).is_ok(), good, "{user:?}");
        }
    }
    assert_eq!(uniproxy_fcgi::param_name("X-Real.Name_1"), "X_REAL_NAME_1");
}

fn answer(bytes: &[u8]) -> Result<(u16, String, Vec<String>, usize), FcgiError> {
    let mut slots = [Header::default(); 8];
    match parse_app_head(bytes, 4096, &mut slots)? {
        Status::Complete { value, head_len } => Ok((value.status, text(value.reason), value.headers.iter().map(|h| format!("{}={}", text(h.name), text(h.value))).collect(), head_len)),
        Status::Partial => Err(FcgiError::CgiHeadTooLarge),
    }
}

#[test]
fn an_answer_begins_with_a_status_line_or_with_fields() {
    assert_eq!(answer(b"HTTP/1.1 404 Not Found\r\nA: b\r\n\r\nbody"), Ok((404, "Not Found".into(), vec!["A=b".into()], 32)));
    assert_eq!(answer(b"HTTP/1.0 200 OK\n\n").unwrap().0, 200);
    assert_eq!(answer(b"HTTP/1.1 200\r\n\r\n").unwrap().1, "");
    assert_eq!(answer(b"Status: 201 Made\r\nA: b\r\n\r\n").unwrap().0, 201);
    assert_eq!(answer(b"Location: /x\r\n\r\n").unwrap().0, 302);
    for bad in [
        &b"HTTP/2.0 200 OK\r\n\r\n"[..],
        b"HTTP/1.2 200 OK\r\n\r\n",
        b"HTTP/1.1 100 Continue\r\n\r\n",
        b"HTTP/1.1 101 Switching Protocols\r\n\r\n",
        b"HTTP/1.1 20 OK\r\n\r\n",
        b"HTTP/1.1 2000 OK\r\n\r\n",
        b"HTTP/1.1  200 OK\r\n\r\n",
        b"HTTP/1.1 200 O\rK\r\n\r\n",
        b"HTTP/1.1 200 OK\0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nHTTP/1.1 200 OK\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nStatus: 200 OK\r\n\r\n",
        b"A: b\r\nHTTP/1.1 200 OK\r\n\r\n",
        b"http/1.1 200 OK\r\n\r\n",
    ] {
        assert_eq!(answer(bad), Err(FcgiError::BadCgiHead), "{}", text(bad));
    }
    // PHP-FPM and its like have no status line.
    let mut slots = [Header::default(); 8];
    assert!(uniproxy_fcgi::parse_cgi_head(b"HTTP/1.1 200 OK\r\n\r\n", 4096, &mut slots).is_err());
}

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic_the_head(line in "(HTTP/1.1 [0-9]{0,4} ?[ -~]{0,5}\r?\n)?", bytes in proptest::collection::vec(any::<u8>(), 0..300), max in 0usize..400) {
        let bytes = [line.as_bytes(), &bytes].concat();
        let mut slots = [Header::default(); 8];
        let whole = parse_app_head(&bytes, max, &mut slots);
        if let Ok(Status::Complete { head_len, value }) = whole {
            prop_assert!(head_len <= bytes.len() && (200..1000).contains(&value.status));
            // Fewer bytes give the same head or none yet.
            for cut in 0..head_len {
                let mut slots = [Header::default(); 8];
                prop_assert_eq!(parse_app_head(&bytes[..cut], max, &mut slots), Ok(Status::Partial));
            }
        }
    }

    #[test]
    fn whatever_is_told_can_be_read_back(
        names in proptest::collection::vec("[A-Za-z_-]{1,6}", 0..8),
        value in "[ -~]{0,200}",
        extra in proptest::collection::vec(("[A-Za-z_-]{1,8}", "[ -~]{0,6}"), 0..4),
    ) {
        let headers: Vec<Header<'_>> = names.iter().map(|n| header(n, &value)).collect();
        let extra: Vec<(&[u8], &[u8])> = extra.iter().map(|(n, v)| (n.as_bytes(), v.as_bytes())).collect();
        let req = request(b"/a?b", b"/a", &headers, &extra);
        let (mut a, mut b) = (Vec::new(), Vec::new());
        prop_assert_eq!(write_gateway(&mut a, WSGI, &req), write_gateway(&mut b, Gateway::Scgi, &req));
        if !a.is_empty() {
            let (_, uwsgi, rest) = read_uwsgi(&a);
            let (mut scgi, scgi_rest) = read_scgi(&b);
            scgi.remove("SCGI");
            prop_assert_eq!(uwsgi, scgi);
            prop_assert!(rest.is_empty() && scgi_rest.is_empty());
        }
    }
}
