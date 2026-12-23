//! Implicit sample casts (configuration.txt section 7.3, "Samples are typed").
//!
//! A sample is cast to the type a converter, a matching method or a pattern expects. A cast
//! that the documentation does not allow yields `None`, which the caller treats as a missing
//! sample.

use std::borrow::Cow;
use std::net::IpAddr;

use crate::sample::{Kind, Sample};

/// Casts `s` to `to`. Returns `None` when HAProxy has no conversion between the two types.
///
/// Rules (7.3):
/// - bool to int: `0`/`1`. bool to str: `0`/`1` (not stated by the doc; chosen here).
/// - int to bool: non-zero is true. int to str: decimal.
/// - str to int: see [`str_to_int`]. str to bool: the string is parsed as an integer first.
/// - str to ip: the standard textual form of an address.
/// - ip to int: only IPv4 (its 32-bit value). int to ip: the IPv4 address with that value.
///   ip to str: the textual form.
/// - bin to str: truncated at the first NUL. str to bin: free.
/// - bool and int to bin: 8 bytes, the highest first. ip to bin: its 4 or 16 bytes.
/// - bin cannot be cast to bool, int or ip.
pub fn cast<'a>(s: Sample<'a>, to: Kind) -> Option<Sample<'a>> {
    if s.kind() == to {
        return Some(s);
    }
    match (s, to) {
        (Sample::Bool(b), Kind::Int) => Some(Sample::Int(i64::from(b))),
        (Sample::Bool(b), Kind::Str) => Some(Sample::Str(Cow::Owned(
            if b { b"1".to_vec() } else { b"0".to_vec() },
        ))),
        (Sample::Int(i), Kind::Bool) => Some(Sample::Bool(i != 0)),
        (Sample::Int(i), Kind::Str) => Some(Sample::Str(Cow::Owned(i.to_string().into_bytes()))),
        (Sample::Int(i), Kind::Ip) => Some(Sample::Ip(IpAddr::V4((i as u32).into()))),
        (Sample::Bool(b), Kind::Bin) => Some(Sample::Bin(Cow::Owned(i64::from(b).to_be_bytes().to_vec()))),
        (Sample::Int(i), Kind::Bin) => Some(Sample::Bin(Cow::Owned(i.to_be_bytes().to_vec()))),
        (Sample::Ip(ip), Kind::Bin) => Some(Sample::Bin(Cow::Owned(match ip {
            IpAddr::V4(a) => a.octets().to_vec(),
            IpAddr::V6(a) => a.octets().to_vec(),
        }))),
        (Sample::Ip(IpAddr::V4(a)), Kind::Int) => Some(Sample::Int(i64::from(u32::from(a)))),
        (Sample::Ip(ip), Kind::Str) => Some(Sample::Str(Cow::Owned(ip.to_string().into_bytes()))),
        (Sample::Str(s), Kind::Int) => str_to_int(&s).map(Sample::Int),
        (Sample::Str(s), Kind::Bool) => str_to_int(&s).map(|i| Sample::Bool(i != 0)),
        (Sample::Str(s), Kind::Ip) => std::str::from_utf8(&s)
            .ok()
            .and_then(|t| t.parse::<IpAddr>().ok())
            .map(Sample::Ip),
        (Sample::Str(s), Kind::Bin) => Some(Sample::Bin(s)),
        (Sample::Bin(b), Kind::Str) => {
            let cut = b.iter().position(|&c| c == 0).unwrap_or(b.len());
            Some(Sample::Str(match b {
                Cow::Borrowed(x) => Cow::Borrowed(&x[..cut]),
                Cow::Owned(mut v) => {
                    v.truncate(cut);
                    Cow::Owned(v)
                }
            }))
        }
        _ => None,
    }
}

/// Whether [`cast`] knows the way from one type to the other. A value may still be refused: a
/// string that is no address, an IPv6 address as a number.
pub fn castable(from: Kind, to: Kind) -> bool {
    use Kind as K;
    from == to
        || matches!(
            (from, to),
            (K::Bool | K::Ip, K::Int | K::Str | K::Bin) | (K::Int, K::Bool | K::Str | K::Ip | K::Bin) | (K::Str, K::Int | K::Bool | K::Ip | K::Bin) | (K::Bin, K::Str)
        )
}

/// HAProxy's string-to-integer cast: an optional leading sign, then the digits read until the
/// first non-digit. No digits gives zero, but an empty string fails. Values that do not fit
/// in an `i64` are clamped to the nearest bound.
pub fn str_to_int(s: &[u8]) -> Option<i64> {
    if s.is_empty() {
        return None;
    }
    let (negative, digits) = match s[0] {
        b'-' => (true, &s[1..]),
        b'+' => (false, &s[1..]),
        _ => (false, s),
    };
    // Accumulate in i128 and stop growing once past 2^63 so the loop cannot overflow.
    const CAP: i128 = 1 << 63;
    let mut v: i128 = 0;
    for &c in digits {
        if !c.is_ascii_digit() {
            break;
        }
        v = (v * 10 + i128::from(c - b'0')).min(CAP);
    }
    if negative {
        v = -v;
    }
    Some(v.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64)
}
