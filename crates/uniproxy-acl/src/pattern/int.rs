//! Integer patterns (`-m int`, 7.1.2): ranges, `N:M` and dotted versions, and the comparison operators.

/// Integer comparison operators (7.1.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntOp {
    Eq,
    Ge,
    Gt,
    Le,
    Lt,
}

impl IntOp {
    pub fn from_name(name: &str) -> Option<IntOp> {
        Some(match name {
            "eq" => IntOp::Eq,
            "ge" => IntOp::Ge,
            "gt" => IntOp::Gt,
            "le" => IntOp::Le,
            "lt" => IntOp::Lt,
            _ => return None,
        })
    }
}

/// An inclusive integer range. Bounds are `i128` so that `gt i64::MAX` is representable as empty.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IntRange {
    pub lo: i128,
    pub hi: i128,
}

impl IntRange {
    /// The value, when there is only one.
    pub(crate) fn single(self) -> Option<i64> {
        if self.lo == self.hi { i64::try_from(self.lo).ok() } else { None }
    }

    pub(crate) fn contains(self, v: i64) -> bool {
        let v = i128::from(v);
        self.lo <= v && v <= self.hi
    }
}

const I64_MIN: i128 = i64::MIN as i128;
const I64_MAX: i128 = i64::MAX as i128;

/// Parses one integer bound. `a.b` is the two-integer form of 7.1.2, encoded as HAProxy's
/// `pat_parse_dotted_ver` does: `(a << 16) + b` (so `3:3.1` covers 0x30000 through 0x30001,
/// the values `req.ssl_ver` returns for SSL 3.0 and TLS 1.0).
pub fn parse_int_bound(text: &str) -> Result<i128, String> {
    if let Some((major, minor)) = text.split_once('.') {
        let a: u8 = major
            .parse()
            .map_err(|_| format!("'{text}' is not a valid version number"))?;
        let b: u8 = minor
            .parse()
            .map_err(|_| format!("'{text}' is not a valid version number"))?;
        return Ok((i128::from(a) << 16) + i128::from(b));
    }
    text.parse::<i64>()
        .map(i128::from)
        .map_err(|_| format!("'{text}' is not an integer"))
}

/// Parses an integer pattern: `N`, `N:M`, `:M`, `N:`, or a single value with an operator.
///
/// When a bound is written as a decimal (`3.1`), a bare integer bound next to it is read as a
/// decimal too, so `3:3.1` means 3.0 through 3.1. This is the only reading under which the
/// documented SSL example (`req.ssl_ver 3:3.1`) selects SSLv3.
pub fn parse_int_pattern(text: &str, op: Option<IntOp>) -> Result<IntRange, String> {
    if let Some(op) = op {
        if text.contains(':') {
            return Err(format!("operator takes a single value, not the range '{text}'"));
        }
        let v = parse_int_bound(text)?;
        return Ok(match op {
            IntOp::Eq => IntRange { lo: v, hi: v },
            IntOp::Ge => IntRange { lo: v, hi: I64_MAX },
            IntOp::Gt => IntRange { lo: v + 1, hi: I64_MAX },
            IntOp::Le => IntRange { lo: I64_MIN, hi: v },
            IntOp::Lt => IntRange { lo: I64_MIN, hi: v - 1 },
        });
    }
    let decimal = text.contains('.');
    // A bare bound in a decimal range is major.0.
    let bound = |t: &str| -> Result<i128, String> {
        if decimal && !t.is_empty() && !t.contains('.') {
            Ok(parse_int_bound(t)? << 16)
        } else {
            parse_int_bound(t)
        }
    };
    match text.split_once(':') {
        None => {
            let v = parse_int_bound(text)?;
            Ok(IntRange { lo: v, hi: v })
        }
        Some((lo, hi)) => {
            let lo = if lo.is_empty() { I64_MIN } else { bound(lo)? };
            let hi = if hi.is_empty() { I64_MAX } else { bound(hi)? };
            if lo > hi {
                return Err(format!("empty integer range '{text}'"));
            }
            Ok(IntRange { lo, hi })
        }
    }
}
