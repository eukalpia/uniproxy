#![no_main]

//! HTTP dates. Written dates read back to the same instant, the strict IMF-fixdate reader agrees with
//! a plain reference on any 29-byte input, and the lenient reader takes everything the strict one does.

use libfuzzer_sys::fuzz_target;
use uniproxy_time::{http_date, parse_http_date, parse_imf_fixdate};

/// The last second of year 9999: the range that IMF-fixdate can write.
const MAX_SECS: i64 = 253_402_300_799;

const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

fn leap(y: i64) -> bool {
    y % 4 == 0 && (y % 100 != 0 || y % 400 == 0)
}

fn days_in_month(y: i64, m: i64) -> i64 {
    match m {
        2 if leap(y) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Days from 1970-01-01 to the given date (proleptic Gregorian, H. Hinnant's formula).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The IMF-fixdate `Sun, 06 Nov 1994 08:49:37 GMT`, read field by field. Any weekday name is accepted,
/// as the reader does; the date and the time must be valid. Second 60 is a leap second (RFC 5322 3.3
/// allows it), and counts as the next minute.
fn reference_imf(value: &[u8]) -> Option<i64> {
    let text = std::str::from_utf8(value).ok()?;
    let fields: Vec<&str> = text.split(' ').collect();
    if value.len() != 29 || fields.len() != 6 {
        return None;
    }
    let weekday = fields[0].strip_suffix(',')?;
    if !WEEKDAYS.contains(&weekday) {
        return None;
    }
    let digits = |s: &str, n: usize| (s.len() == n && s.bytes().all(|b| b.is_ascii_digit())).then(|| s.parse::<i64>().ok()).flatten();
    let day = digits(fields[1], 2)?;
    let month = MONTHS.iter().position(|m| *m == fields[2])? as i64 + 1;
    let year = digits(fields[3], 4)?;
    let time: Vec<&str> = fields[4].split(':').collect();
    if time.len() != 3 || time.iter().any(|t| t.len() != 2) {
        return None;
    }
    let (h, mi, s) = (digits(time[0], 2)?, digits(time[1], 2)?, digits(time[2], 2)?);
    if fields[5] != "GMT" || !(1..=days_in_month(year, month)).contains(&day) || h > 23 || mi > 59 || s > 60 {
        return None;
    }
    Some(days_from_civil(year, month, day) * 86_400 + h * 3600 + mi * 60 + s)
}

fuzz_target!(|data: &[u8]| {
    // 1. Written dates read back, in both readers.
    if data.len() >= 8 {
        let raw = i64::from_le_bytes(data[..8].try_into().unwrap());
        let secs = raw.rem_euclid(MAX_SECS + 1);
        let text = http_date(secs);
        assert_eq!(text.len(), 29, "{text:?}");
        assert_eq!(parse_imf_fixdate(text.as_bytes()), Some(secs), "{text:?}");
        assert_eq!(parse_http_date(text.as_bytes()), Some(secs), "{text:?}");
    }

    // 2. Any input, and a date written from the input with some of its bytes changed (so that
    //    valid-looking dates are common): the strict reader agrees with the reference, and the lenient
    //    reader takes everything the strict one does, with the same instant.
    let mut near = http_date(data.first().map_or(0, |&b| i64::from(b) * 1_000_003)).into_bytes();
    for pair in data.get(1..).unwrap_or(&[]).chunks(2) {
        if let [pos, value] = pair {
            near[usize::from(*pos) % 29] = *value;
        }
    }
    for input in [data, near.as_slice()] {
        let strict = parse_imf_fixdate(input);
        assert_eq!(strict, reference_imf(input), "strict reader and reference differ on {:?}", String::from_utf8_lossy(input));
        if let Some(secs) = strict {
            assert_eq!(parse_http_date(input), Some(secs), "the lenient reader does not take {:?}", String::from_utf8_lossy(input));
        }
    }
    // 3. Whatever the lenient reader takes is a moment that can be written again.
    if let Some(secs) = parse_http_date(data) {
        assert!(secs.abs() < i64::MAX / 4, "absurd instant from {:?}", String::from_utf8_lossy(data));
    }
});
