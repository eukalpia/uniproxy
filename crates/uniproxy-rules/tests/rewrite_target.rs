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
