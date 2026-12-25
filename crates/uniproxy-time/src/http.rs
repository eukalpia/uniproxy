//! HTTP dates (RFC 9110 section 5.6.7).

use crate::{Civil, WEEKDAYS, month_abbr, unix_secs};

/// `secs` since the epoch as an IMF-fixdate: `Sun, 06 Nov 1994 08:49:37 GMT`.
pub fn http_date(secs: i64) -> String {
    let c = Civil::at(secs);
    format!(
        "{}, {:02} {} {:04} {:02}:{:02}:{:02} GMT",
        &WEEKDAYS[c.weekday() as usize][..3],
        c.day,
        month_abbr(c.month),
        c.year,
        c.hour,
        c.minute,
        c.second,
    )
}

/// Parses an IMF-fixdate, the only form a sender may generate, and nothing else.
pub fn parse_imf_fixdate(value: &[u8]) -> Option<i64> {
    // Fixed layout, 29 bytes: "Sun, 06 Nov 1994 08:49:37 GMT".
    let fixed = value.len() == 29
        && &value[3..5] == b", "
        && value[7] == b' '
        && value[11] == b' '
        && value[16] == b' '
        && value[19] == b':'
        && value[22] == b':'
        && &value[25..] == b" GMT"
        && WEEKDAYS.iter().any(|d| d.as_bytes()[..3] == value[..3]);
    if !fixed {
        return None;
    }
    let month = (1..=12).find(|&m| month_abbr(m).as_bytes() == &value[8..11])?;
    let n = |range: std::ops::Range<usize>| number(&value[range]);
    unix_secs(i64::from(n(12..16)?), month, n(5..7)?, n(17..19)?, n(20..22)?, n(23..25)?)
}

/// Parses any of the three HTTP formats: IMF-fixdate, RFC 850 (`Sunday, 06-Nov-94 08:49:37
/// GMT`) and asctime (`Sun Nov  6 08:49:37 1994`), leniently about names and spacing.
pub fn parse_http_date(value: &[u8]) -> Option<i64> {
    let (mut month, mut time, mut numbers) = (None, None, [(0u32, 0); 2]);
    let mut seen = 0;
    for token in value.split(|c| c.is_ascii_whitespace() || matches!(c, b',' | b'-')).filter(|t| !t.is_empty()) {
        if token.contains(&b':') {
            let mut parts = token.split(|c| *c == b':').map(number);
            time = Some((parts.next()??, parts.next()??, parts.next()??));
            if parts.next().is_some() {
                return None;
            }
        } else if token[0].is_ascii_digit() {
            // Day and year come in this order in all three.
            let n = number(token)?;
            if let Some(slot) = numbers.get_mut(seen) {
                *slot = (n, token.len());
                seen += 1;
            }
        } else if token.len() >= 3 && month.is_none() {
            // Other words (weekdays, GMT) say nothing here.
            month = (1..=12).find(|&m| token[..3].eq_ignore_ascii_case(month_abbr(m).as_bytes()));
        }
    }
    let ([(day, _), (year, digits)], (hour, minute, second)) = (numbers, time?);
    if seen < 2 {
        return None;
    }
    let year = match (year, digits) {
        (70.., ..=2) => year + 1900,
        (_, ..=2) => year + 2000,
        _ => year,
    };
    unix_secs(i64::from(year), month?, day, hour, minute, second)
}

/// One to nine digits.
fn number(digits: &[u8]) -> Option<u32> {
    let fits = (1..=9).contains(&digits.len()) && digits.iter().all(u8::is_ascii_digit);
    fits.then(|| digits.iter().fold(0, |n, d| n * 10 + u32::from(d - b'0')))
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: i64 = 784_111_777;

    #[test]
    fn writes_and_reads_the_rfc_example() {
        assert_eq!(http_date(T), "Sun, 06 Nov 1994 08:49:37 GMT");
        assert_eq!(http_date(0), "Thu, 01 Jan 1970 00:00:00 GMT");
        for secs in [0, 1, 86_399, 951_782_400, T, 2_147_483_647, 4_102_444_800] {
            assert_eq!(parse_imf_fixdate(http_date(secs).as_bytes()), Some(secs));
            assert_eq!(parse_http_date(http_date(secs).as_bytes()), Some(secs));
        }
    }

    #[test]
    fn reads_the_obsolete_forms() {
        assert_eq!(parse_http_date(b"Sunday, 06-Nov-94 08:49:37 GMT"), Some(T));
        assert_eq!(parse_http_date(b"Sun Nov  6 08:49:37 1994"), Some(T));
        assert_eq!(parse_imf_fixdate(b"Sunday, 06-Nov-94 08:49:37 GMT"), None);
        assert_eq!(parse_imf_fixdate(b"Sun Nov  6 08:49:37 1994"), None);
    }

    #[test]
    fn only_a_year_of_two_digits_is_short_for_another() {
        for (short, long) in [("70", "1970"), ("99", "1999"), ("00", "2000"), ("69", "2069")] {
            let of = |year| parse_http_date(format!("Sun, 06 Nov {year} 08:49:37 GMT").as_bytes());
            assert!(of(short).is_some() && of(short) == of(long), "{short}");
        }
        assert_eq!(parse_http_date(b"Sat, 10 Jul 0071 03:22:24 GMT"), parse_imf_fixdate(b"Sat, 10 Jul 0071 03:22:24 GMT"));
    }

    #[test]
    fn garbage_is_not_a_date() {
        for bad in [
            &b""[..],
            b"not a date",
            b"Sun, 31 Feb 1994 08:49:37 GMT",
            b"Sun, 06 Nov 1994 25:00:00 GMT",
            b"Sun, 06 Nov 1994 08:49 GMT",
            b"Sun, 06 Nov 1994 08:49:37:00 GMT",
            b"Sun, 06 Nov 99999999999999999999 08:49:37 GMT",
            b"Sun, 06 1994 08:49:37 GMT",
            b"Nov 08:49:37",
        ] {
            assert_eq!(parse_http_date(bad), None, "{}", String::from_utf8_lossy(bad));
            assert_eq!(parse_imf_fixdate(bad), None, "{}", String::from_utf8_lossy(bad));
        }
        assert_eq!(parse_imf_fixdate(b"Sun, 06 Nov 1994 08:49:37 PST"), None);
        assert_eq!(parse_imf_fixdate(b"Sun, 06xNov 1994 08:49:37 GMT"), None);
    }
}
