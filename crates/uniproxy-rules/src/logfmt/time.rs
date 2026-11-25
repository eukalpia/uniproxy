//! Date formats of the log (`%t`, `%T`, `%Tl`, `%tr`, `%trg`, `%trl`). No libc: the calendar
//! comes from the day count, and the offset comes from `LogInfo`.

use super::info::LogTime;

const MONTHS: [&[u8; 3]; 12] = [
    b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov", b"Dec",
];

/// Room for the longest date this module writes (`dd/Mmm/yyyy:hh:mm:ss.mmm` and a zone).
pub(crate) const DATE_LEN: usize = 40;

/// `dd/Mmm/yyyy:hh:mm:ss.mmm` in local time (`%t`, `%tr`), no zone.
pub(crate) fn local_ms(buf: &mut [u8; DATE_LEN], at: LogTime, offset: i32) -> &[u8] {
    let n = write_date(buf, at.secs.saturating_add(i64::from(offset)));
    buf[n] = b'.';
    let n = n + 1;
    let n = pad(buf, n, u64::from(at.millis), 3);
    &buf[..n]
}

/// `dd/Mmm/yyyy:hh:mm:ss +hhmm` (`%T`, `%Tl`, `%trg`, `%trl`).
pub(crate) fn with_zone(buf: &mut [u8; DATE_LEN], at: LogTime, offset: i32) -> &[u8] {
    let n = write_date(buf, at.secs.saturating_add(i64::from(offset)));
    buf[n] = b' ';
    let n = n + 1;
    buf[n] = if offset < 0 { b'-' } else { b'+' };
    let abs = offset.unsigned_abs();
    let n = pad(buf, n + 1, u64::from(abs / 3600), 2);
    let n = pad(buf, n, u64::from(abs % 3600 / 60), 2);
    &buf[..n]
}

/// Writes `dd/Mmm/yyyy:hh:mm:ss` for the local seconds `local` and returns its length.
fn write_date(buf: &mut [u8; DATE_LEN], local: i64) -> usize {
    let days = local.div_euclid(86_400);
    let sod = local.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let mut n = pad(buf, 0, u64::from(day), 2);
    buf[n] = b'/';
    n += 1;
    buf[n..n + 3].copy_from_slice(MONTHS[(month - 1) as usize]);
    n += 3;
    buf[n] = b'/';
    n += 1;
    if year < 0 {
        buf[n] = b'-';
        n += 1;
    }
    n = pad(buf, n, year.unsigned_abs(), 4);
    buf[n] = b':';
    n += 1;
    n = pad(buf, n, (sod / 3600) as u64, 2);
    buf[n] = b':';
    n += 1;
    n = pad(buf, n, (sod % 3600 / 60) as u64, 2);
    buf[n] = b':';
    n += 1;
    pad(buf, n, (sod % 60) as u64, 2)
}

/// Writes `value` in decimal with at least `width` digits and returns the new length.
fn pad(buf: &mut [u8; DATE_LEN], at: usize, value: u64, width: usize) -> usize {
    let mut digits = [0u8; 20];
    let mut len = 0;
    let mut v = value;
    loop {
        digits[len] = b'0' + (v % 10) as u8;
        len += 1;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    let total = len.max(width);
    let mut n = at;
    for _ in len..total {
        buf[n] = b'0';
        n += 1;
    }
    for i in (0..len).rev() {
        buf[n] = digits[i];
        n += 1;
    }
    n
}

/// Proleptic Gregorian (year, month 1-12, day 1-31) of a day count since 1970-01-01. Howard
/// Hinnant's `civil_from_days`.
pub(crate) fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_dates() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(-1), (1969, 12, 31));
        assert_eq!(civil_from_days(11_016), (2000, 2, 29));
        assert_eq!(civil_from_days(11_017), (2000, 3, 1));
        assert_eq!(civil_from_days(19_782), (2024, 2, 29));
    }

    #[test]
    fn formats() {
        let mut buf = [0u8; DATE_LEN];
        let at = LogTime {
            secs: 1_233_922_454,
            millis: 655,
        };
        assert_eq!(local_ms(&mut buf, at, 0), b"06/Feb/2009:12:14:14.655");
        assert_eq!(with_zone(&mut buf, at, 0), b"06/Feb/2009:12:14:14 +0000");
        assert_eq!(
            with_zone(&mut buf, at, -18_000),
            b"06/Feb/2009:07:14:14 -0500"
        );
        assert_eq!(
            with_zone(&mut buf, at, 19_800),
            b"06/Feb/2009:17:44:14 +0530"
        );
    }
}
