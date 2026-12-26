//! format_json output must be valid JSON that round-trips the record.

use std::time::{Duration, UNIX_EPOCH};

use serde_json::Value;
use uniproxy_log::{AccessRecord, LineBuf, Request, format_json};

#[test]
fn json_lines_parse_back_with_correct_values() {
    let hostile = "/x\"y\\z\n\t\x1b\u{9b}ü😀";
    let cases: Vec<AccessRecord<'_>> = vec![
        AccessRecord {
            ts: UNIX_EPOCH + Duration::from_millis(1_700_000_000_456),
            client: "192.0.2.1:1".parse().unwrap(),
            frontend: "fe",
            backend: "be",
            server: Some("[2001:db8::1]:443".parse().unwrap()),
            request: Some(Request { method: "POST", path: hostile, status: 503 }),
            bytes_in: 12,
            bytes_out: 0,
            datagrams: None,
            duration: Duration::from_micros(987_654),
            termination: "SC",
        },
        AccessRecord {
            ts: UNIX_EPOCH,
            client: "[::1]:65535".parse().unwrap(),
            frontend: "fe",
            backend: "-",
            server: None,
            request: Some(Request { method: "GET", path: "/", status: 404 }),
            bytes_in: 0,
            bytes_out: 0,
            datagrams: None,
            duration: Duration::ZERO,
            termination: "--",
        },
    ];

    for rec in &cases {
        let mut lb = LineBuf::new();
        format_json(rec, &mut lb);
        let line = std::str::from_utf8(lb.as_bytes()).unwrap();
        assert!(!line.contains('\n'), "one line per object");
        let v: Value = serde_json::from_str(line).expect("valid JSON");
        assert_eq!(v["client"], rec.client.to_string());
        assert_eq!(v["method"], rec.request.unwrap().method);
        assert_eq!(v["path"], rec.request.unwrap().path);
        assert_eq!(v["status"], rec.request.unwrap().status);
        assert_eq!(v["bytes_in"], rec.bytes_in);
        assert_eq!(v["bytes_out"], rec.bytes_out);
        assert_eq!(v["duration_us"], rec.duration.as_micros() as u64);
        assert_eq!(v["termination"], rec.termination);
        match rec.server {
            Some(s) => assert_eq!(v["server"], s.to_string()),
            None => assert!(v["server"].is_null()),
        }
    }
}

#[test]
fn more_fields_come_at_the_end_and_cannot_break_out() {
    let rec = AccessRecord {
        ts: UNIX_EPOCH,
        client: "192.0.2.1:1".parse().unwrap(),
        frontend: "fe",
        backend: "-",
        server: None,
        request: None,
        bytes_in: 0,
        bytes_out: 0,
        duration: Duration::ZERO,
        termination: "--",
        datagrams: None,
    };
    let mut more = Vec::new();
    uniproxy_log::push_json_field(&mut more, "agent", b"a \"b\"\\ \n\0,\"status\":1}");
    uniproxy_log::push_json_field(&mut more, "raw", b"\xff\xc3\xa9");
    let mut lb = LineBuf::new();
    uniproxy_log::format_json_with(&rec, &more, &mut lb);
    let line = std::str::from_utf8(lb.as_bytes()).unwrap();
    let v: Value = serde_json::from_str(line).expect("valid JSON");
    assert_eq!((v["agent"].as_str(), v["raw"].as_str()), (Some("a \"b\"\\ \n\0,\"status\":1}"), Some("\u{fffd}\u{e9}")));
    assert!(v["status"].is_null() && v["termination"] == "--");
    // Each of the names that a line has by itself is one that it has.
    let request = AccessRecord { request: Some(Request { method: "GET", path: "/", status: 200 }), datagrams: Some((1, 2)), ..rec };
    let mut lb = LineBuf::new();
    format_json(&request, &mut lb);
    let v: Value = serde_json::from_slice(lb.as_bytes()).unwrap();
    let mut names: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
    let mut known = uniproxy_log::JSON_FIELDS;
    names.sort_unstable();
    known.sort_unstable();
    assert_eq!(names, known);
}
