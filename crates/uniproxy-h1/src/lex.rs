//! Byte classes, OWS trimming, list splitting, and CRLF line reading.

use crate::{H1Error, Limits};

pub(crate) const CR: u8 = b'\r';
pub(crate) const LF: u8 = b'\n';
pub(crate) const SP: u8 = b' ';
pub(crate) const HTAB: u8 = b'\t';

/// RFC 9110 `tchar`: the bytes allowed in a token.
pub(crate) fn is_tchar(b: u8) -> bool {
    matches!(
        b,
        b'!' | b'#'
            | b'$'
            | b'%'
            | b'&'
            | b'\''
            | b'*'
            | b'+'
            | b'-'
            | b'.'
            | b'^'
            | b'_'
            | b'`'
            | b'|'
            | b'~'
    ) || b.is_ascii_alphanumeric()
}

/// True when `s` is a non-empty token.
pub(crate) fn is_token(s: &[u8]) -> bool {
    !s.is_empty() && s.iter().all(|&b| is_tchar(b))
}

/// Optional whitespace: SP or HTAB.
pub(crate) fn is_ows(b: u8) -> bool {
    b == SP || b == HTAB
}

/// Trims OWS from both ends.
pub(crate) fn trim_ows(mut s: &[u8]) -> &[u8] {
    while let [first, rest @ ..] = s {
        if !is_ows(*first) {
            break;
        }
        s = rest;
    }
    while let [rest @ .., last] = s {
        if !is_ows(*last) {
            break;
        }
        s = rest;
    }
    s
}

/// Bytes allowed in a field value: HTAB, visible ASCII, SP, and obs-text (0x80 and up).
/// Other controls and DEL are rejected.
pub(crate) fn is_field_value_byte(b: u8) -> bool {
    b == HTAB || (0x20..=0x7e).contains(&b) || b >= 0x80
}

/// ASCII case-insensitive comparison against a known lowercase or mixed-case name.
pub(crate) fn eq_ci(a: &[u8], b: &str) -> bool {
    a.eq_ignore_ascii_case(b.as_bytes())
}

/// Splits a comma-separated list. Each element has OWS trimmed. Empty elements are
/// returned as empty slices so that callers can reject them.
pub(crate) fn list_elements(value: &[u8]) -> impl Iterator<Item = &[u8]> {
    value.split(|&b| b == b',').map(trim_ows)
}

/// Parses `1*DIGIT` into a `u64`. Returns `None` for empty input, any non-digit, or overflow.
pub(crate) fn parse_digits_u64(s: &[u8]) -> Option<u64> {
    if s.is_empty() {
        return None;
    }
    let mut value: u64 = 0;
    for &b in s {
        if !b.is_ascii_digit() {
            return None;
        }
        value = value.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
    }
    Some(value)
}

/// Result of reading one line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Line<'b> {
    /// A complete line without its CRLF, and the position just after the CRLF.
    Text { text: &'b [u8], next: usize },
    /// No complete line is available yet.
    Incomplete,
}

/// Reads one CRLF-terminated line that starts at `pos`.
///
/// The first CR or LF decides the outcome. A bare LF, or a CR not followed by LF, is an error.
/// A terminator at or after `max_head_bytes` means the head cannot fit, so the result is
/// `HeadTooLarge`. The position check comes before the byte check, so a prefix of the input
/// and the whole input agree on the error.
pub(crate) fn read_line<'b>(
    buf: &'b [u8],
    pos: usize,
    limits: &Limits,
) -> Result<Line<'b>, H1Error> {
    let max = limits.max_head_bytes;
    let rest = &buf[pos..];
    let Some(offset) = rest.iter().position(|&b| b == CR || b == LF) else {
        // A terminator would sit at or after buf.len(). Once that is past the limit,
        // the head cannot fit.
        return if buf.len() > max {
            Err(H1Error::HeadTooLarge)
        } else {
            Ok(Line::Incomplete)
        };
    };
    let idx = pos + offset;
    if idx >= max {
        return Err(H1Error::HeadTooLarge);
    }
    if buf[idx] == LF {
        return Err(H1Error::BareLf);
    }
    // buf[idx] is CR.
    if idx + 1 == buf.len() {
        return Ok(Line::Incomplete);
    }
    if buf[idx + 1] != LF {
        return Err(H1Error::BareCr);
    }
    let next = idx + 2;
    if next > max {
        return Err(H1Error::HeadTooLarge);
    }
    Ok(Line::Text {
        text: &buf[pos..idx],
        next,
    })
}
