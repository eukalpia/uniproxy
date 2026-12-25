//! Byte-exact output of every `format`, PRI arithmetic, truncation and minlevel.
//!
//! Fixed inputs: time 2024-01-02T03:04:05.123456Z (unix 1704164645), hostname `host1`,
//! tag `haproxy`, pid 4242, facility `local0` (16), level `info` (6), so PRI = 134.

use uniproxy_syslog::{Ident, Level, LogDirective, LogRecord, Timestamp, render_line};

const UNIX_SECS: i64 = 1_704_164_645;
const MICROS: u32 = 123_456;

fn ident() -> Ident {
    Ident {
        tag: "haproxy".to_string(),
        hostname: Some("host1".to_string()),
        pid: 4242,
        tz_offset_secs: 0,
    }
}

fn directive(spec: &str) -> LogDirective {
    LogDirective::parse(spec).expect("valid directive")
}

fn record(level: Level, msg: &[u8]) -> LogRecord<'_> {
    LogRecord {
        level,
        timestamp: Timestamp::new(UNIX_SECS, MICROS),
        tag: None,
        message: msg,
        sd: b"",
    }
}

fn line(spec: &str, ident: &Ident, level: Level, msg: &[u8]) -> String {
    String::from_utf8(render_line(&directive(spec), ident, &record(level, msg))).expect("utf8")
}

#[test]
fn rfc3164_is_the_default_format() {
    let out = line("127.0.0.1:514 local0 info", &ident(), Level::Info, b"hello");
    assert_eq!(out, "<134>Jan  2 03:04:05 host1 haproxy[4242]: hello");
}

#[test]
fn rfc3164_byte_exact() {
    let out = line(
        "127.0.0.1:514 format rfc3164 local0 info",
        &ident(),
        Level::Info,
        b"hello",
    );
    assert_eq!(out, "<134>Jan  2 03:04:05 host1 haproxy[4242]: hello");
}

#[test]
fn rfc3164_without_hostname_uses_localhost() {
    let mut id = ident();
    id.hostname = None;
    let out = line(
        "127.0.0.1:514 format rfc3164 local0 info",
        &id,
        Level::Info,
        b"hello",
    );
    assert_eq!(out, "<134>Jan  2 03:04:05 localhost haproxy[4242]: hello");
}

#[test]
fn rfc3164_without_tag_has_no_colon() {
    let mut id = ident();
    id.tag = String::new();
    let out = line(
        "127.0.0.1:514 format rfc3164 local0 info",
        &id,
        Level::Info,
        b"hello",
    );
    assert_eq!(out, "<134>Jan  2 03:04:05 host1 hello");
}

#[test]
fn rfc5424_byte_exact() {
    let out = line(
        "127.0.0.1:514 format rfc5424 local0 info",
        &ident(),
        Level::Info,
        b"hello",
    );
    assert_eq!(
        out,
        "<134>1 2024-01-02T03:04:05.123456+00:00 host1 haproxy 4242 - - hello"
    );
}

#[test]
fn rfc5424_missing_hostname_and_tag_use_nil_values() {
    let mut id = ident();
    id.hostname = None;
    id.tag = String::new();
    let out = line(
        "127.0.0.1:514 format rfc5424 local0 info",
        &id,
        Level::Info,
        b"hello",
    );
    assert_eq!(
        out,
        "<134>1 2024-01-02T03:04:05.123456+00:00 - - 4242 - - hello"
    );
}

#[test]
fn short_byte_exact_has_level_only() {
    let out = line(
        "127.0.0.1:514 format short local0 info",
        &ident(),
        Level::Info,
        b"hello",
    );
    assert_eq!(out, "<6>hello");
}

#[test]
fn timed_byte_exact() {
    let out = line(
        "127.0.0.1:514 format timed local0 info",
        &ident(),
        Level::Info,
        b"hello",
    );
    assert_eq!(out, "<6>2024-01-02T03:04:05.123456+00:00 hello");
}

#[test]
fn iso_byte_exact() {
    let out = line(
        "127.0.0.1:514 format iso local0 info",
        &ident(),
        Level::Info,
        b"hello",
    );
    assert_eq!(out, "2024-01-02T03:04:05.123456+00:00 hello");
}

#[test]
fn priority_byte_exact_has_facility_and_level() {
    let out = line(
        "127.0.0.1:514 format priority local0 info",
        &ident(),
        Level::Info,
        b"hello",
    );
    assert_eq!(out, "<134>hello");
}

#[test]
fn raw_byte_exact_is_message_only() {
    let out = line(
        "127.0.0.1:514 format raw local0 info",
        &ident(),
        Level::Info,
        b"hello",
    );
    assert_eq!(out, "hello");
}

#[test]
fn local_byte_exact_strips_hostname() {
    let out = line(
        "127.0.0.1:514 format local local0 info",
        &ident(),
        Level::Info,
        b"hello",
    );
    assert_eq!(out, "<134>Jan  2 03:04:05 haproxy[4242]: hello");
}

#[test]
fn pri_is_facility_times_eight_plus_level() {
    let cases = [
        ("kern", Level::Emerg, 0),
        ("user", Level::Warning, 12),
        ("daemon", Level::Notice, 29),
        ("local0", Level::Info, 134),
        ("local7", Level::Debug, 191),
    ];
    for (fac, level, pri) in cases {
        let spec = format!("127.0.0.1:514 format priority {fac} debug");
        let out = line(&spec, &ident(), level, b"m");
        assert_eq!(out, format!("<{pri}>m"), "facility {fac} level {level:?}");
    }
}

#[test]
fn short_timed_and_raw_do_not_depend_on_facility_in_pri() {
    // short and timed carry only the level; the facility is ignored.
    let out = line(
        "127.0.0.1:514 format short local7 info",
        &ident(),
        Level::Info,
        b"x",
    );
    assert_eq!(out, "<6>x");
    let out = line(
        "127.0.0.1:514 format timed kern info",
        &ident(),
        Level::Info,
        b"x",
    );
    assert_eq!(out, "<6>2024-01-02T03:04:05.123456+00:00 x");
}

#[test]
fn timezone_offset_shifts_legacy_and_iso_times() {
    let mut id = ident();
    id.tz_offset_secs = 2 * 3600;
    let out = line(
        "127.0.0.1:514 format rfc3164 local0 info",
        &id,
        Level::Info,
        b"hello",
    );
    assert_eq!(out, "<134>Jan  2 05:04:05 host1 haproxy[4242]: hello");
    let out = line(
        "127.0.0.1:514 format rfc5424 local0 info",
        &id,
        Level::Info,
        b"hello",
    );
    assert_eq!(
        out,
        "<134>1 2024-01-02T05:04:05.123456+02:00 host1 haproxy 4242 - - hello"
    );
}

#[test]
fn negative_timezone_offset_can_cross_the_day_boundary() {
    let mut id = ident();
    id.tz_offset_secs = -(5 * 3600 + 30 * 60);
    let out = line(
        "127.0.0.1:514 format rfc3164 local0 info",
        &id,
        Level::Info,
        b"hello",
    );
    assert_eq!(out, "<134>Jan  1 21:34:05 host1 haproxy[4242]: hello");
    let out = line(
        "127.0.0.1:514 format iso local0 info",
        &id,
        Level::Info,
        b"hello",
    );
    assert_eq!(out, "2024-01-01T21:34:05.123456-05:30 hello");
}

#[test]
fn minlevel_caps_more_severe_messages() {
    // minlevel notice (5): an emerg message is logged as notice; info stays info.
    let spec = "127.0.0.1:514 format priority local0 debug notice";
    assert_eq!(line(spec, &ident(), Level::Emerg, b"m"), "<133>m");
    assert_eq!(line(spec, &ident(), Level::Alert, b"m"), "<133>m");
    assert_eq!(line(spec, &ident(), Level::Info, b"m"), "<134>m");
}

#[test]
fn record_tag_overrides_ident_tag() {
    let d = directive("127.0.0.1:514 format rfc3164 local0 info");
    let rec = LogRecord {
        level: Level::Info,
        timestamp: Timestamp::new(UNIX_SECS, MICROS),
        tag: Some("proxy-x"),
        message: b"hello",
        sd: b"",
    };
    let out = String::from_utf8(render_line(&d, &ident(), &rec)).expect("utf8");
    assert_eq!(out, "<134>Jan  2 03:04:05 host1 proxy-x[4242]: hello");
}

#[test]
fn trailing_lf_and_nul_bytes_are_stripped_from_message() {
    let out = line(
        "127.0.0.1:514 format raw local0 info",
        &ident(),
        Level::Info,
        b"hello\n\0\n",
    );
    assert_eq!(out, "hello");
}

#[test]
fn embedded_newlines_are_escaped_so_they_cannot_start_a_line() {
    // HAProxy writes them raw. Here a client's LF would start a second message at the receiver.
    let out = line(
        "127.0.0.1:514 format raw local0 info",
        &ident(),
        Level::Info,
        b"a\nb\x7f\0c",
    );
    assert_eq!(out, "a#0Ab#7F#00c");
}

#[test]
fn truncation_leaves_room_for_the_trailing_lf() {
    // HAProxy writes at most len-1 bytes of header+message, then appends LF.
    let msg = vec![b'a'; 300];
    let out = render_line(
        &directive("127.0.0.1:514 len 80 format raw local0 info"),
        &ident(),
        &record(Level::Info, &msg),
    );
    assert_eq!(out.len(), 79);
    assert!(out.iter().all(|&b| b == b'a'));
}

#[test]
fn truncation_applies_to_the_header_too() {
    let mut id = ident();
    id.tag = "t".repeat(200);
    let out = render_line(
        &directive("127.0.0.1:514 len 80 format rfc3164 local0 info"),
        &id,
        &record(Level::Info, b"hello"),
    );
    assert_eq!(out.len(), 79);
    assert!(out.starts_with(b"<134>Jan  2 03:04:05 host1 "));
}

#[test]
fn messages_shorter_than_len_are_not_truncated() {
    let out = line(
        "127.0.0.1:514 len 80 format raw local0 info",
        &ident(),
        Level::Info,
        b"hello",
    );
    assert_eq!(out, "hello");
}

#[test]
fn empty_message_renders_header_only() {
    // HAProxy skips empty messages before sending; render_line itself keeps the header.
    let out = line(
        "127.0.0.1:514 format rfc3164 local0 info",
        &ident(),
        Level::Info,
        b"",
    );
    assert_eq!(out, "<134>Jan  2 03:04:05 host1 haproxy[4242]: ");
}
