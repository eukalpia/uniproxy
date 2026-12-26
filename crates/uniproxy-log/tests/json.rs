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
