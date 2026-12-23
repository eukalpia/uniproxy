//! Log-injection defense: request data can never split or forge a line.

use std::net::SocketAddr;
use std::time::{Duration, UNIX_EPOCH};

use uniproxy_log::{AccessRecord, LineBuf, Request, format_default, format_json};

fn record<'a>(path: &'a str, method: &'a str) -> AccessRecord<'a> {
    AccessRecord {
        ts: UNIX_EPOCH + Duration::from_millis(1_000_000_123),
        client: "192.0.2.1:51234".parse::<SocketAddr>().unwrap(),
        frontend: "http-in",
        backend: "api",
        server: Some("10.0.0.5:8080".parse().unwrap()),
        request: Some(Request { method, path, status: 200 }),
        bytes_in: 0,
        bytes_out: 42,
        duration: Duration::from_micros(1_250),
        termination: "--",
    }
}

#[test]
fn hostile_path_stays_on_one_line_and_is_escaped() {
    let path = "/a\nFORGED 200\"x\x1b[2J\r\\";
    let mut lb = LineBuf::new();
    format_default(&record(path, "GET"), &mut lb);
    let line = std::str::from_utf8(lb.as_bytes()).unwrap();

    assert!(!line.contains('\n') && !line.contains('\r') && !line.contains('\x1b'));
    // Only the two quotes around the request field may appear unescaped.
    assert_eq!(line.matches('"').count(), 2);
    assert!(
        line.ends_with(r#""GET /a\x0aFORGED\x20200\x22x\x1b[2J\x0d\x5c""#),
        "got: {line}"
    );
}

#[test]
fn json_escapes_control_characters_and_keeps_one_line() {
    let path = "/a\nb\x1b\"c\\";
    let mut lb = LineBuf::new();
    format_json(&record(path, "GET"), &mut lb);
    let line = std::str::from_utf8(lb.as_bytes()).unwrap();
    assert!(!line.contains('\n'));
    assert!(!line.contains('\x1b'));
    assert!(line.contains(r#""path":"/a\nb\u001b\"c\\""#), "got: {line}");
}

#[test]
fn quoted_helper_escapes_quote_backslash_and_controls() {
    let mut lb = LineBuf::new();
    lb.push_quoted("a\"b\\c\nd\x7f");
    assert_eq!(lb.as_bytes(), br#""a\x22b\x5cc\x0ad\x7f""#);
}
