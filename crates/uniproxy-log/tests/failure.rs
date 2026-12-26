//! Lines about connections that failed before a request: the layouts and the logging call.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use uniproxy_addr::Addr;
use uniproxy_log::{FailRecord, LineBuf, LogOptions, Level, Logger, Sink, format_failure_default, format_failure_json, log_failure};

fn at_epoch_plus(secs: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(secs)
}

fn client() -> Addr {
    Addr::from(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 7), 40000)))
}

fn short(rec: &FailRecord<'_>) -> String {
    let mut lb = LineBuf::new();
    format_failure_default(rec, &mut lb);
    String::from_utf8(lb.as_bytes().to_vec()).unwrap()
}

fn json(rec: &FailRecord<'_>) -> String {
    let mut lb = LineBuf::new();
    format_failure_json(rec, &mut lb);
    String::from_utf8(lb.as_bytes().to_vec()).unwrap()
}

#[test]
fn short_line_has_time_client_frontend_and_message() {
    let rec = FailRecord {
        ts: at_epoch_plus(1_700_000_000),
        client: client(),
        frontend: "https-in",
        message: "SSL handshake failure",
    };
    assert_eq!(
        short(&rec),
        "2023-11-14T22:13:20.000Z 192.0.2.7:40000 https-in SSL handshake failure"
    );
}

#[test]
fn the_message_is_the_one_given() {
    let rec = FailRecord { ts: at_epoch_plus(0), client: client(), frontend: "in", message: "Received an invalid PROXY protocol header" };
    assert!(short(&rec).ends_with(" in Received an invalid PROXY protocol header"));
}

#[test]
fn a_frontend_name_cannot_break_the_short_line() {
    let rec = FailRecord {
        ts: at_epoch_plus(0),
        client: client(),
        frontend: "a\nb c\"d",
        message: "SSL handshake failure",
    };
    let line = short(&rec);
    assert!(!line.bytes().any(|b| b < 0x20 || b == b'"'), "{line:?}");
    assert!(line.ends_with(" a\\x0ab\\x20c\\x22d SSL handshake failure"), "{line:?}");
}

#[test]
fn a_message_cannot_end_the_short_line() {
    let rec = FailRecord { ts: at_epoch_plus(0), client: client(), frontend: "in", message: "it said\n\x1b[2J \"no\"" };
    assert!(short(&rec).ends_with(" in it said#0a#1b[2J \"no\""), "{:?}", short(&rec));
}

#[test]
fn json_line_is_one_object_with_escaped_strings() {
    let rec = FailRecord {
        ts: at_epoch_plus(1_700_000_000),
        client: client(),
        frontend: "x\"\n\u{7f}",
        message: "Received an invalid PROXY protocol header",
    };
    let text = json(&rec);
    let value: serde_json::Value = serde_json::from_str(&text).unwrap_or_else(|e| panic!("{text}: {e}"));
    assert_eq!(value["client"], "192.0.2.7:40000");
    assert_eq!(value["frontend"], "x\"\n\u{7f}");
    assert_eq!(value["message"], "Received an invalid PROXY protocol header");
    assert!(!text.bytes().any(|b| b < 0x20 || b == 0x7f));
}

#[test]
fn log_failure_writes_the_line_at_its_level_to_the_sink() {
    let path = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("failure-line-{}.log", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let logger = Logger::try_start(Sink::File(path.clone()), LogOptions::default()).unwrap();
    let handle = logger.handle();
    let rec = FailRecord { ts: at_epoch_plus(0), client: client(), frontend: "in", message: "SSL handshake failure" };
    log_failure(&handle, Level::Err, b"", &rec, false);
    log_failure(&handle, Level::Info, b"", &rec, true);
    drop(logger);
    let text = std::fs::read_to_string(&path).unwrap();
    let _ = std::fs::remove_file(&path);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2, "{text}");
    assert_eq!(lines[0], "1970-01-01T00:00:00.000Z 192.0.2.7:40000 in SSL handshake failure");
    assert!(lines[1].starts_with("{\"ts\":\"1970-01-01T00:00:00.000Z\""), "{}", lines[1]);
}
