//! Field and pseudo-header validation (RFC 9113 sections 8.2 and 8.3).
//! Operates on decoded fields; every violation is a stream error of type PROTOCOL_ERROR.

use crate::error::{ErrorCode, H2Error, StreamId};

#[cfg(test)]
mod tests;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MessageKind {
    /// Ordinary request: `:method`, `:scheme`, `:path` required.
    Request,
    /// CONNECT request: `:method` and `:authority` only.
    ConnectRequest,
    /// CONNECT that asks for a protocol (RFC 8441): all request pseudo-headers and `:protocol`.
    ExtendedConnect,
    /// Response: `:status` required, no request pseudo-headers.
    Response,
    /// Trailers: no pseudo-headers at all.
    Trailers,
}

pub fn validate_fields<'a, I>(
    stream_id: StreamId,
    kind: MessageKind,
    fields: I,
) -> Result<(), H2Error>
where
    I: IntoIterator<Item = (&'a [u8], &'a [u8])>,
{
    let bad = || H2Error::stream(stream_id, ErrorCode::PROTOCOL_ERROR);

    let allowed = match kind {
        MessageKind::Request => P_METHOD | P_SCHEME | P_PATH | P_AUTHORITY,
        MessageKind::ConnectRequest => P_METHOD | P_AUTHORITY,
        MessageKind::ExtendedConnect => P_EXTENDED,
        MessageKind::Response => P_STATUS,
        MessageKind::Trailers => 0,
    };

    let mut seen: u8 = 0;
    let mut regular_seen = false;
    let mut method: Option<&[u8]> = None;
    let mut authority: Option<&[u8]> = None;
    let mut host: Option<&[u8]> = None;

    for (name, value) in fields {
        validate_value(value).ok_or_else(bad)?;

        if name.first() == Some(&b':') {
            // Pseudo-header: must precede all regular fields, be known, allowed, and unique.
            let bit = pseudo_bit(name).ok_or_else(bad)?;
            if regular_seen || allowed & bit == 0 || seen & bit != 0 {
                return Err(bad());
            }
            seen |= bit;
            match bit {
                P_METHOD => method = Some(value),
                P_AUTHORITY => authority = Some(value),
                P_PATH if value.is_empty() || (value[0] != b'/' && value != b"*") => {
                    return Err(bad());
                }
                P_PROTOCOL if value.is_empty() || !value.iter().all(|&b| is_token(b) || b == b'/') => {
                    return Err(bad());
                }
                P_STATUS if !(value.len() == 3 && value.iter().all(u8::is_ascii_digit)) => {
                    return Err(bad());
                }
                _ => {}
            }
            continue;
        }

        regular_seen = true;
        validate_regular_name(name).ok_or_else(bad)?;
        match name {
            b"connection" | b"keep-alive" | b"proxy-connection" | b"transfer-encoding"
            | b"upgrade" => {
                return Err(bad());
            }
            b"te" if value != b"trailers" => return Err(bad()),
            b"host" => host = Some(value),
            _ => {}
        }
    }

    match kind {
        MessageKind::Request => {
            if seen & (P_METHOD | P_SCHEME | P_PATH) != P_METHOD | P_SCHEME | P_PATH {
                return Err(bad());
            }
            if method == Some(b"CONNECT") {
                return Err(bad());
            }
            if disagree(authority, host) {
                return Err(bad());
            }
        }
        MessageKind::ConnectRequest => {
            if seen != P_METHOD | P_AUTHORITY || method != Some(b"CONNECT") {
                return Err(bad());
            }
        }
        MessageKind::ExtendedConnect => {
            if seen != P_EXTENDED || method != Some(b"CONNECT") || disagree(authority, host) {
                return Err(bad());
            }
        }
        MessageKind::Response => {
            if seen & P_STATUS == 0 {
                return Err(bad());
            }
        }
        MessageKind::Trailers => {}
    }
    Ok(())
}

const P_METHOD: u8 = 1 << 0;
const P_SCHEME: u8 = 1 << 1;
const P_PATH: u8 = 1 << 2;
const P_AUTHORITY: u8 = 1 << 3;
const P_STATUS: u8 = 1 << 4;
const P_PROTOCOL: u8 = 1 << 5;
const P_EXTENDED: u8 = P_METHOD | P_SCHEME | P_PATH | P_AUTHORITY | P_PROTOCOL;

/// Whether `:authority` and `host` name different hosts.
fn disagree(authority: Option<&[u8]>, host: Option<&[u8]>) -> bool {
    matches!((authority, host), (Some(a), Some(h)) if a != h)
}

/// RFC 9110 section 5.6.2.
fn is_token(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

fn pseudo_bit(name: &[u8]) -> Option<u8> {
    match name {
        b":method" => Some(P_METHOD),
        b":scheme" => Some(P_SCHEME),
        b":path" => Some(P_PATH),
        b":authority" => Some(P_AUTHORITY),
        b":status" => Some(P_STATUS),
        b":protocol" => Some(P_PROTOCOL),
        _ => None,
    }
}

/// RFC 9113 section 8.2.1: no NUL, LF, CR; no leading or trailing SP or HTAB.
/// Returns `None` on violation.
fn validate_value(value: &[u8]) -> Option<()> {
    if value.iter().any(|&b| b == 0 || b == b'\n' || b == b'\r') {
        return None;
    }
    if let (Some(&first), Some(&last)) = (value.first(), value.last())
        && (matches!(first, b' ' | b'\t') || matches!(last, b' ' | b'\t'))
    {
        return None;
    }
    Some(())
}

/// RFC 9113 section 8.2.1: characters 0x21-0x7e except uppercase letters and colon.
fn validate_regular_name(name: &[u8]) -> Option<()> {
    let ok = !name.is_empty()
        && name
            .iter()
            .all(|&b| (0x21..=0x7e).contains(&b) && !b.is_ascii_uppercase() && b != b':');
    ok.then_some(())
}
