//! The request path, as the application sees it (RFC 3875 section 4.1.13).

use crate::error::FcgiError;

/// Splits a request-target at its first `?`: the path and the query string, without the `?`.
pub fn split_target(target: &[u8]) -> (&[u8], Option<&[u8]>) {
    match target.iter().position(|&b| b == b'?') {
        Some(q) => (&target[..q], Some(&target[q + 1..])),
        None => (target, None),
    }
}

/// Decodes the percent-escapes of a raw path into `out` and checks the result.
///
/// The path must start with `/`. After decoding it may not hold a control byte, and no segment
/// may be `..`: `%2e%2e` is `..` too. The application would otherwise get a script file outside
/// the document root.
///
/// # Errors
///
/// [`FcgiError::BadPath`] for any of those.
pub fn decode_path(raw: &[u8], out: &mut Vec<u8>) -> Result<(), FcgiError> {
    if raw.first() != Some(&b'/') {
        return Err(FcgiError::BadPath);
    }
    out.clear();
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'%' {
            let hi = raw.get(i + 1).copied().and_then(hex_value).ok_or(FcgiError::BadPath)?;
            let lo = raw.get(i + 2).copied().and_then(hex_value).ok_or(FcgiError::BadPath)?;
            out.push(hi << 4 | lo);
            i += 3;
        } else {
            out.push(raw[i]);
            i += 1;
        }
    }
    check_decoded(out)
}

/// The checks of [`decode_path`], for a path that is already decoded.
pub fn check_decoded(path: &[u8]) -> Result<(), FcgiError> {
    if path.first() != Some(&b'/') || path.iter().any(|&b| b < 0x20 || b == 0x7F) {
        return Err(FcgiError::BadPath);
    }
    if path.split(|&b| b == b'/').any(|seg| seg == b"..") {
        return Err(FcgiError::BadPath);
    }
    Ok(())
}

fn hex_value(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
