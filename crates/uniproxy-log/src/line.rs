//! Line formatting buffer and escaping helpers.
//!
//! A [`LineBuf`] is handed to the closure of [`LogHandle::log`](crate::LogHandle::log)
//! and writes straight into the ring. The same type can also own its bytes
//! in memory (see [`LineBuf::new`]), which is what tests and the formatting
//! helpers use when no ring is involved.

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::ring::RingCursor;

const HEX: &[u8; 16] = b"0123456789abcdef";

/// Destination of formatted bytes: an owned vector, or the producer side of a ring.
pub(crate) enum Target<'a> {
    Mem(Vec<u8>),
    Ring(RingCursor<'a>),
}

/// A line under construction.
///
/// All `push_*` methods are infallible. When the buffer belongs to a ring and
/// the ring has no room left, the bytes are discarded and the line is marked
/// as overflowed; the caller (see [`LogHandle::log`](crate::LogHandle::log))
/// then drops the whole line instead of publishing a partial one.
pub struct LineBuf<'a> {
    pub(crate) target: Target<'a>,
}

impl LineBuf<'static> {
    /// Creates an empty in-memory line buffer.
    pub fn new() -> Self {
        LineBuf {
            target: Target::Mem(Vec::with_capacity(256)),
        }
    }

    /// Empties an in-memory buffer so that it can be reused. No effect on ring buffers.
    pub fn clear(&mut self) {
        if let Target::Mem(v) = &mut self.target {
            v.clear();
        }
    }

    /// Returns the bytes formatted so far.
    ///
    /// Only meaningful for buffers created by [`LineBuf::new`]. A buffer that
    /// writes into a ring never exposes its bytes and returns an empty slice.
    pub fn as_bytes(&self) -> &[u8] {
        match &self.target {
            Target::Mem(v) => v,
            Target::Ring(_) => &[],
        }
    }
}

impl Default for LineBuf<'static> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> LineBuf<'a> {
    /// Appends raw bytes.
    pub(crate) fn put(&mut self, bytes: &[u8]) {
        match &mut self.target {
            Target::Mem(v) => v.extend_from_slice(bytes),
            Target::Ring(c) => c.put(bytes),
        }
    }

    /// Appends bytes that are already escaped for a log line (log-format output). Control
    /// bytes are still written as `#XX`, so nothing can end the line early.
    pub fn push_logline(&mut self, bytes: &[u8]) {
        let mut start = 0;
        for (i, &b) in bytes.iter().enumerate() {
            if b < 0x20 || b == 0x7f {
                self.put(&bytes[start..i]);
                self.put(&[b'#', HEX[usize::from(b >> 4)], HEX[usize::from(b & 15)]]);
                start = i + 1;
            }
        }
        self.put(&bytes[start..]);
    }

    /// Appends a string verbatim. The caller is responsible for making sure
    /// it contains no request data; use [`push_escaped`](Self::push_escaped)
    /// or [`push_quoted`](Self::push_quoted) for that.
    pub fn push_str(&mut self, s: &str) {
        self.put(s.as_bytes());
    }

    /// Appends an unsigned decimal number.
    pub fn push_u64(&mut self, v: u64) {
        let mut buf = [0u8; 20];
        let mut i = buf.len();
        let mut v = v;
        loop {
            i -= 1;
            buf[i] = b'0' + (v % 10) as u8;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        self.put(&buf[i..]);
    }

    /// Appends `v` as exactly `width` decimal digits, zero-padded on the left.
    /// `v` must fit in `width` digits.
    pub(crate) fn push_fixed(&mut self, mut v: u64, width: usize) {
        let mut buf = [b'0'; 20];
        for i in (0..width).rev() {
            buf[i] = b'0' + (v % 10) as u8;
            v /= 10;
        }
        self.put(&buf[..width]);
    }

    /// Appends an IP address in its canonical text form (no allocation).
    pub fn push_ip(&mut self, ip: IpAddr) {
        // `fmt::Write` writes straight into the buffer; nothing is allocated.
        let _ = fmt::write(self, format_args!("{ip}"));
    }

    /// Appends `ip:port`, using `[ip]:port` for IPv6 (no allocation).
    pub fn push_addr(&mut self, addr: SocketAddr) {
        let _ = fmt::write(self, format_args!("{addr}"));
    }

    /// Appends `s` with every byte that is not printable ASCII escaped as
    /// `\xNN` (lowercase hex). Space, `"` and `\` are escaped too, so the
    /// result is one unambiguous token that cannot contain a line break,
    /// a terminal escape sequence, or a forged field separator.
    pub fn push_escaped(&mut self, s: &str) {
        for &b in s.as_bytes() {
            if (0x21..=0x7e).contains(&b) && b != b'"' && b != b'\\' {
                self.put(&[b]);
            } else {
                self.put(&[b'\\', b'x', HEX[(b >> 4) as usize], HEX[(b & 0xf) as usize]]);
            }
        }
    }

    /// Appends `s` wrapped in double quotes, escaped as [`push_escaped`](Self::push_escaped).
    pub fn push_quoted(&mut self, s: &str) {
        self.put(b"\"");
        self.push_escaped(s);
        self.put(b"\"");
    }

    /// Appends `t` as RFC 3339 UTC with millisecond precision, for example
    /// `2023-11-14T22:13:20.123Z`. Computed with integer arithmetic only.
    ///
    /// Times before the Unix epoch are clamped to `1970-01-01T00:00:00.000Z`,
    /// and times after `9999-12-31T23:59:59.999Z` are clamped to that value,
    /// so the output always has the fixed width of 24 characters.
    pub fn push_timestamp(&mut self, t: SystemTime) {
        const MAX_SECS: u64 = 253_402_300_799; // 9999-12-31T23:59:59Z
        let (secs, millis) = match t.duration_since(UNIX_EPOCH) {
            Ok(d) if d.as_secs() <= MAX_SECS => (d.as_secs(), d.subsec_millis()),
            Ok(_) => (MAX_SECS, 999),
            Err(_) => (0, 0),
        };
        let (year, month, day) = civil_from_days((secs / 86_400) as i64);
        let sod = secs % 86_400;
        let (hh, mm, ss) = (sod / 3600, sod % 3600 / 60, sod % 60);
        self.push_fixed(year as u64, 4);
        self.put(b"-");
        self.push_fixed(month as u64, 2);
        self.put(b"-");
        self.push_fixed(day as u64, 2);
        self.put(b"T");
        self.push_fixed(hh, 2);
        self.put(b":");
        self.push_fixed(mm, 2);
        self.put(b":");
        self.push_fixed(ss, 2);
        self.put(b".");
        self.push_fixed(u64::from(millis), 3);
        self.put(b"Z");
    }

    /// Appends a duration in milliseconds with three decimals, for example `12.345`.
    pub(crate) fn push_millis(&mut self, d: Duration) {
        let us = d.as_micros().min(u64::MAX as u128) as u64;
        self.push_u64(us / 1000);
        self.put(b".");
        self.push_fixed(us % 1000, 3);
    }
}

impl fmt::Write for LineBuf<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.put(s.as_bytes());
        Ok(())
    }
}

/// Converts days since 1970-01-01 to a proleptic Gregorian (year, month, day).
/// Howard Hinnant's `civil_from_days`, public domain.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}
