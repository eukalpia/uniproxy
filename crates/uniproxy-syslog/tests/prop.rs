//! Property tests: formatting never panics and never produces a line longer than `len`.

use proptest::prelude::*;
use uniproxy_syslog::{Ident, Level, LogDirective, LogRecord, Timestamp, render_line};

const FORMATS: [&str; 8] = [
    "local", "rfc3164", "rfc5424", "priority", "short", "timed", "iso", "raw",
];
const FACILITIES: [&str; 24] = [
    "kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron", "auth2",
    "ftp", "ntp", "audit", "alert", "cron2", "local0", "local1", "local2", "local3", "local4",
    "local5", "local6", "local7",
];
const LEVELS: [&str; 8] = [
    "emerg", "alert", "crit", "err", "warning", "notice", "info", "debug",
];

proptest! {
    #[test]
    fn formatting_never_panics_and_never_exceeds_len(
        len in 80usize..=65535,
        format in 0usize..8,
        facility in 0usize..24,
        level in 0usize..8,
        minlevel in 0usize..8,
        secs in 0i64..253_402_214_400,
        micros in 0u32..2_000_000,
        tz in -86_399i32..86_400,
        tag in ".{0,300}",
        host in proptest::option::of(".{0,300}"),
        pid in any::<u32>(),
        msg in proptest::collection::vec(any::<u8>(), 0..70_000),
    ) {
        let spec = format!(
            "127.0.0.1:514 len {len} format {} {} {} {}",
            FORMATS[format], FACILITIES[facility], LEVELS[level], LEVELS[minlevel]
        );
        let directive = LogDirective::parse(&spec).unwrap();
        let ident = Ident { tag: tag.clone(), hostname: host.clone(), pid, tz_offset_secs: tz };
        let rec = LogRecord {
            level: LEVELS[level].parse::<Level>().unwrap(),
            timestamp: Timestamp::new(secs, micros),
            tag: None,
            message: &msg,
            sd: b"",
        };
        let line = render_line(&directive, &ident, &rec);
        // The line is written with a trailing LF, so the whole thing stays within len.
        prop_assert!(line.len() < len, "line {} bytes, len {}", line.len(), len);
    }
}

#[test]
fn extreme_timestamps_do_not_panic() {
    for secs in [i64::MIN, i64::MAX, -1, 0, 253_402_300_799 + 10_000_000] {
        let ts = Timestamp::new(secs, u32::MAX);
        let ident = Ident {
            tag: "t".into(),
            hostname: Some("h".into()),
            pid: 1,
            tz_offset_secs: 86_399,
        };
        for format in FORMATS {
            let d =
                LogDirective::parse(&format!("127.0.0.1 format {format} local0 debug")).unwrap();
            let rec = LogRecord {
                level: Level::Info,
                timestamp: ts,
                tag: None,
                message: b"m",
                sd: b"",
            };
            let line = render_line(&d, &ident, &rec);
            assert!(line.len() < 1024);
        }
    }
}
