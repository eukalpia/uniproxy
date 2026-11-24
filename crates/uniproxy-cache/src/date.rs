//! HTTP-date (RFC 9110 section 5.6.7) parsing and formatting.
//!
//! Only the IMF-fixdate form is accepted. The obsolete RFC 850 and asctime forms are
//! rejected. Callers treat a rejected date conservatively (see `docs/learn/19-cache.md`).

const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// Parses an IMF-fixdate such as `Sun, 06 Nov 1994 08:49:37 GMT` into UNIX seconds.
///
/// Dates before 1970 and dates that do not exist (31 February) are rejected.
pub fn parse_http_date(value: &[u8]) -> Option<u64> {
    // Fixed layout, 29 bytes: "Sun, 06 Nov 1994 08:49:37 GMT".
    if value.len() != 29
        || &value[3..5] != b", "
        || value[16] != b' '
        || value[19] != b':'
        || value[22] != b':'
        || &value[25..29] != b" GMT"
    {
        return None;
    }
    let weekday = std::str::from_utf8(&value[0..3]).ok()?;
    if !WEEKDAYS.contains(&weekday) {
        return None;
    }
    let day = digits(&value[5..7])?;
    let month_name = std::str::from_utf8(&value[8..11]).ok()?;
    let month = MONTHS.iter().position(|m| *m == month_name)? as u32 + 1;
    let year = digits(&value[12..16])?;
    let hour = digits(&value[17..19])?;
    let minute = digits(&value[20..22])?;
    let second = digits(&value[23..25])?;

    if year < 1970
        || day == 0
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let days = days_from_civil(i64::from(year), i64::from(month), i64::from(day));
    let days = u64::try_from(days).ok()?;
    Some(days * 86_400 + u64::from(hour) * 3_600 + u64::from(minute) * 60 + u64::from(second))
}

/// Formats UNIX seconds as an IMF-fixdate.
pub fn format_http_date(secs: u64) -> String {
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let (year, month, day) = civil_from_days(days as i64);
    // 1970-01-01 was a Thursday, index 4 with Sunday = 0.
    let weekday = WEEKDAYS[((days + 4) % 7) as usize];
    format!(
        "{weekday}, {day:02} {} {year:04} {:02}:{:02}:{:02} GMT",
        MONTHS[(month - 1) as usize],
        rem / 3_600,
        (rem % 3_600) / 60,
        rem % 60,
    )
}

fn digits(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    bytes
        .iter()
        .try_fold(0u32, |acc, b| Some(acc * 10 + u32::from(b - b'0')))
}

fn is_leap(year: u32) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        2 if is_leap(year) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Days since 1970-01-01 for a proleptic Gregorian date (Howard Hinnant's algorithm).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Inverse of [`days_from_civil`].
fn civil_from_days(days: i64) -> (u32, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = (yoe + era * 400 + i64::from(month <= 2)) as u32;
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_rfc_example() {
        // RFC 9110 section 5.6.7 example: 06 Nov 1994 08:49:37 GMT.
        assert_eq!(
            parse_http_date(b"Sun, 06 Nov 1994 08:49:37 GMT"),
            Some(784_111_777)
        );
    }

    #[test]
    fn parses_the_test_clock_origin() {
        assert_eq!(
            parse_http_date(b"Tue, 14 Nov 2023 22:13:20 GMT"),
            Some(1_700_000_000)
        );
    }

    #[test]
    fn format_and_parse_round_trip() {
        for secs in [
            0u64,
            1,
            86_399,
            951_782_400,
            1_700_000_000,
            2_147_483_647,
            4_102_444_800,
        ] {
            assert_eq!(
                parse_http_date(format_http_date(secs).as_bytes()),
                Some(secs)
            );
        }
    }

    #[test]
    fn format_matches_the_imf_fixdate_layout() {
        assert_eq!(
            format_http_date(784_111_777),
            "Sun, 06 Nov 1994 08:49:37 GMT"
        );
    }

    #[test]
    fn rejects_other_formats_and_garbage() {
        for bad in [
            &b""[..],
            b"0",
            b"yesterday",
            b"Sunday, 06-Nov-94 08:49:37 GMT",
            b"Sun Nov  6 08:49:37 1994",
            b"Sun, 31 Feb 1994 08:49:37 GMT",
            b"Sun, 06 Nov 1994 25:00:00 GMT",
            b"Sun, 06 Nov 1994 08:49:37 PST",
            b"Sun, 06 Nov 1969 08:49:37 GMT",
        ] {
            assert_eq!(
                parse_http_date(bad),
                None,
                "{:?} must be rejected",
                String::from_utf8_lossy(bad)
            );
        }
    }
}
