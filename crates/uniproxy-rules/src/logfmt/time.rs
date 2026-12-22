//! Date formats of the log (`%t`, `%T`, `%Tl`, `%tr`, `%trg`, `%trl`). No libc: the offset
//! comes from `LogInfo`.

use uniproxy_time::{Civil, month_abbr};

use super::info::LogTime;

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
    let c = Civil::at(local);
    let mut n = pad(buf, 0, u64::from(c.day), 2);
    buf[n] = b'/';
    n += 1;
    buf[n..n + 3].copy_from_slice(month_abbr(c.month).as_bytes());
    n += 3;
    buf[n] = b'/';
    n += 1;
    if c.year < 0 {
        buf[n] = b'-';
        n += 1;
    }
    n = pad(buf, n, c.year.unsigned_abs(), 4);
    buf[n] = b':';
    n += 1;
    n = pad(buf, n, u64::from(c.hour), 2);
    buf[n] = b':';
    n += 1;
    n = pad(buf, n, u64::from(c.minute), 2);
    buf[n] = b':';
    n += 1;
    pad(buf, n, u64::from(c.second), 2)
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

#[cfg(test)]
mod tests {
    use super::*;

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
