//! Exact layout of the default format and of timestamps.

use std::net::SocketAddr;
use std::time::{Duration, UNIX_EPOCH};

use proptest::prelude::*;
use uniproxy_log::{AccessRecord, LineBuf, Request, format_default};

fn sample(ts_ms: u64) -> AccessRecord<'static> {
    AccessRecord {
        ts: UNIX_EPOCH + Duration::from_millis(ts_ms),
        client: "192.0.2.7:40000".parse::<SocketAddr>().unwrap(),
        frontend: "https-in",
        backend: "api",
        server: Some("10.1.2.3:8080".parse().unwrap()),
        request: Some(Request { method: "GET", path: "/v1/items?id=7", status: 200 }),
        bytes_in: 123,
        bytes_out: 4567,
        duration: Duration::from_micros(12_345),
        termination: "--",
    }
}

#[test]
fn default_layout_is_exact() {
    let mut lb = LineBuf::new();
    format_default(&sample(1_700_000_000_123), &mut lb);
    assert_eq!(
        std::str::from_utf8(lb.as_bytes()).unwrap(),
        "2023-11-14T22:13:20.123Z 192.0.2.7:40000 https-in api/10.1.2.3:8080 200 123 4567 12.345 -- \"GET /v1/items?id=7\""
    );
}

#[test]
fn missing_server_prints_dash() {
    let mut rec = sample(0);
    rec.server = None;
    let mut lb = LineBuf::new();
    format_default(&rec, &mut lb);
    assert!(
        std::str::from_utf8(lb.as_bytes())
            .unwrap()
            .contains(" api/- 200 ")
    );
}

#[test]
fn known_timestamps() {
    let cases = [
        (0u64, "1970-01-01T00:00:00.000Z"),
        (951_782_400_999, "2000-02-29T00:00:00.999Z"), // leap day
        (4_102_444_800_000, "2100-01-01T00:00:00.000Z"),
        (253_402_300_799_999, "9999-12-31T23:59:59.999Z"),
    ];
    for (ms, want) in cases {
        let mut lb = LineBuf::new();
        lb.push_timestamp(UNIX_EPOCH + Duration::from_millis(ms));
        assert_eq!(std::str::from_utf8(lb.as_bytes()).unwrap(), want);
    }
}

/// Reference implementation: deliberately naive (year-by-year and
/// month-by-month subtraction), independent of the civil-from-days formula
/// used by the crate.
fn reference(ms: u64) -> String {
    let is_leap = |y: u64| (y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400);
    let mut days = ms / 86_400_000;
    let rem = ms % 86_400_000;
    let mut year = 1970u64;
    loop {
        let len = if is_leap(year) { 366 } else { 365 };
        if days < len {
            break;
        }
        days -= len;
        year += 1;
    }
    let month_len = |m: u64| match m {
        2 if is_leap(year) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    let mut month = 1u64;
    while days >= month_len(month) {
        days -= month_len(month);
        month += 1;
    }
    let day = days + 1;
    let (h, mi, s, milli) = (
        rem / 3_600_000,
        rem / 60_000 % 60,
        rem / 1000 % 60,
        rem % 1000,
    );
    format!("{year:04}-{month:02}-{day:02}T{h:02}:{mi:02}:{s:02}.{milli:03}Z")
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4096))]

    #[test]
    fn timestamp_matches_reference(ms in 0u64..=253_402_300_799_999u64) {
        let mut lb = LineBuf::new();
        lb.push_timestamp(UNIX_EPOCH + Duration::from_millis(ms));
        prop_assert_eq!(std::str::from_utf8(lb.as_bytes()).unwrap(), reference(ms));
    }
}
