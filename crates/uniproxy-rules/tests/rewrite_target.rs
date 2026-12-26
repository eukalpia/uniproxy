//! Rules that write the request target or the method: what they write must keep the request
//! line one line. A value from the request (a header, a variable) can carry a space, a control
//! byte, a `#` or a byte above 0x7e; the target is then percent-encoded, and a method that is
//! not a token is not taken.

use crate::common::*;
use uniproxy_acl::ctx::TestCtx;
use uniproxy_rules::Phase;

/// Every byte of a target is printable ASCII without a space, and there is no fragment.
fn is_valid_target(t: &[u8]) -> bool {
    t.iter().all(|b| (0x21..=0x7e).contains(b)) && !t.contains(&b'#')
}

#[test]
fn set_path_encodes_space_fragment_control_and_high_bytes_from_a_header() {
    let ctx = request().header("x", "a b#c\r\nX: y\u{e9}");
    let rs = parse(Phase::Request, &["set-path /p%[req.hdr(x)]"]).expect("parses");
    let (_, edits) = run(&rs, &ctx);
    let uri = edits.uri().expect("set").to_vec();
    assert!(is_valid_target(&uri), "{:?}", String::from_utf8_lossy(&uri));
    assert_eq!(uri, b"/pa%20b%23c%0D%0AX:%20y%C3%A9?x=1".to_vec());
}

#[test]
fn set_path_encodes_a_question_mark_so_the_query_does_not_move() {
    let ctx = request().header("q", "a?b");
    let rs = parse(Phase::Request, &["set-path /p%[req.hdr(q)]"]).expect("parses");
    let (_, edits) = run(&rs, &ctx);
    assert_eq!(edits.uri(), Some(&b"/pa%3Fb?x=1"[..]));
}

#[test]
fn set_query_encodes_space_and_fragment_but_keeps_its_question_marks() {
    let ctx = request().header("q", "a b#c?d");
    let rs = parse(Phase::Request, &["set-query k=%[req.hdr(q)]"]).expect("parses");
    let (_, edits) = run(&rs, &ctx);
    let uri = edits.uri().expect("set").to_vec();
    assert!(is_valid_target(&uri), "{:?}", String::from_utf8_lossy(&uri));
    assert_eq!(uri, b"/a/b?k=a%20b%23c?d".to_vec());
}

#[test]
fn set_uri_encodes_a_space_from_a_header() {
    let ctx = request().header("h", "e x.test");
    let rs = parse(Phase::Request, &["set-uri http://%[req.hdr(h)]/z"]).expect("parses");
    let (_, edits) = run(&rs, &ctx);
    let uri = edits.uri().expect("set").to_vec();
    assert!(is_valid_target(&uri), "{:?}", String::from_utf8_lossy(&uri));
    assert_eq!(uri, b"http://e%20x.test/z".to_vec());
}

#[test]
fn replace_path_encodes_a_value_from_a_header() {
    let ctx = TestCtx::get("/a").header("x", "b c");
    let rs = parse(Phase::Request, &["replace-path /a /%[req.hdr(x)]"]).expect("parses");
    let (_, edits) = run(&rs, &ctx);
    assert_eq!(edits.uri(), Some(&b"/b%20c"[..]));
}

#[test]
fn replace_uri_encodes_a_value_from_a_header() {
    let ctx = TestCtx::get("/a").header("x", "b\r\nc");
    let rs = parse(Phase::Request, &["replace-uri ^/a$ http://h/%[req.hdr(x)]"]).expect("parses");
    let (_, edits) = run(&rs, &ctx);
    let uri = edits.uri().expect("set").to_vec();
    assert!(is_valid_target(&uri), "{:?}", String::from_utf8_lossy(&uri));
    assert_eq!(uri, b"http://h/b%0D%0Ac".to_vec());
}

#[test]
fn a_plain_target_is_written_as_it_is() {
    // In a format `%%` is a percent sign: the configuration writes the escapes as they are.
    let rs = parse(Phase::Request, &["set-path /p%%20q/a%%2Fb", "set-query k=%%7e"]).expect("parses");
    let (_, edits) = run(&rs, &request());
    assert_eq!(edits.uri(), Some(&b"/p%20q/a%2Fb?k=%7e"[..]));
}

#[test]
fn set_method_takes_a_token() {
    let rs = parse(Phase::Request, &["set-method %[req.hdr(m)]"]).expect("parses");
    let (_, edits) = run(&rs, &request().header("m", "PATCH"));
    assert_eq!(edits.method(), Some(&b"PATCH"[..]));
}

#[test]
fn set_method_that_is_not_a_token_has_no_effect() {
    for bad in ["GE T", "GET\r\nHost: x", "GE(T)", "", "G/T", "G\u{e9}T"] {
        let rs = parse(Phase::Request, &["set-method %[req.hdr(m)]"]).expect("parses");
        let (_, edits) = run(&rs, &request().header("m", bad));
        assert_eq!(edits.method(), None, "{bad:?}");
    }
}

#[test]
fn target_rewrites_never_produce_an_empty_or_malformed_request_target() {
    // Missing or non-root path must not clear the target or break origin-form.
    for (rule, ctx) in [
        ("set-path %[req.hdr(p)]", request()),
        ("set-path %[req.hdr(p)]", TestCtx::get("/a").header("p", "noslash")),
        ("set-path %[req.hdr(p)]", TestCtx::get("http://example.com/a").header("p", "noslash")),
        ("set-pathq %[req.hdr(p)]", request()),
        ("set-pathq %[req.hdr(p)]", TestCtx::get("/a").header("p", "noslash?q=1")),
        ("set-uri %[req.hdr(u)]", request()),
        ("set-uri %[req.hdr(u)]", TestCtx::get("/a").header("u", "noslash")),
        ("set-uri %[req.hdr(u)]", TestCtx::get("/a").header("u", "*")),
        ("set-uri %[req.hdr(u)]", TestCtx::get("/a").header("u", "http://example.com?q=1")),
        ("set-uri %[req.hdr(u)]", TestCtx::get("/a").header("u", "http://user@example.com/x")),
        ("replace-path ^/a$ ''", TestCtx::get("/a")),
        ("replace-path ^/a$ noslash", TestCtx::get("/a")),
        ("replace-uri ^/a$ ''", TestCtx::get("/a")),
        ("replace-uri ^/a$ noslash", TestCtx::get("/a")),
    ] {
        let rs = parse(Phase::Request, &[rule]).expect("parses");
        let (_, edits) = run(&rs, &ctx);
        assert_eq!(edits.uri(), None, "{rule}");
    }
    // Setting a query on a bare absolute-form target inserts the root slash before '?'.
    let rs = parse(Phase::Request, &["set-query k=v"]).expect("parses");
    let (_, edits) = run(&rs, &TestCtx::get("http://example.com"));
    assert_eq!(edits.uri(), Some(&b"http://example.com/?k=v"[..]));
    // Its path is that slash for the other rules, and the host stays.
    for (rule, target, want) in [
        ("set-path /x", "http://example.com", "http://example.com/x"),
        ("set-path /x", "http://example.com?a=1", "http://example.com/x?a=1"),
        ("set-pathq /x?b=2", "http://example.com?a=1", "http://example.com/x?b=2"),
        ("replace-path ^/(.*)$ /x/\\1", "http://example.com", "http://example.com/x/"),
        ("replace-pathq ^/(.*)$ /x/\\1", "http://example.com?a=1", "http://example.com/x/?a=1"),
    ] {
        let rs = parse(Phase::Request, &[rule]).expect("parses");
        let (_, edits) = run(&rs, &TestCtx::get(target));
        assert_eq!(edits.uri(), Some(want.as_bytes()), "{rule}: {target}");
    }
    // Asterisk-form cannot receive a query or a non-OPTIONS method.
    let mut opt = TestCtx::get("*");
    opt.method = Some(b"OPTIONS".to_vec());
    let rs = parse(Phase::Request, &["set-query k=v", "set-method GET"]).expect("parses");
    let (_, edits) = run(&rs, &opt);
    assert_eq!(edits.uri(), None);
    assert_eq!(edits.method(), None);
}

#[test]
fn set_header_host_refuses_an_invalid_host_value() {
    for bad in ["", "evil.com foo", "user@evil.com", "evil.com/path", "evil.com:99999", "[::1"] {
        let rs = parse(Phase::Request, &["set-header Host %[req.hdr(h)]"]).expect("parses");
        let (_, edits) = run(&rs, &request().header("h", bad));
        let host = edits
            .request_headers()
            .and_then(|hs| hs.iter().find(|(n, _)| n.eq_ignore_ascii_case(b"host")))
            .map(|(_, v)| v.as_slice());
        assert_ne!(host, Some(bad.as_bytes()), "{bad:?}");
    }
    let rs = parse(Phase::Request, &["set-header Host api.example.com:8443"]).expect("parses");
    let (_, edits) = run(&rs, &request());
    let host = edits
        .request_headers()
        .and_then(|hs| hs.iter().find(|(n, _)| n.eq_ignore_ascii_case(b"host")))
        .map(|(_, v)| v.as_slice());
    assert_eq!(host, Some(&b"api.example.com:8443"[..]));
}
