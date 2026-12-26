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

/// Fields that carry a secret: nobody on the way may put them into a table that others share (RFC 7541 section
/// 7.1.3, RFC 9204 section 7.1.3).
pub fn is_secret(name: &[u8]) -> bool {
    matches!(name, b"authorization" | b"cookie" | b"set-cookie" | b"proxy-authorization")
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

    let is_request = matches!(
        kind,
        MessageKind::Request | MessageKind::ConnectRequest | MessageKind::ExtendedConnect
    );
    let mut seen: u8 = 0;
    let mut regular_seen = false;
    let mut method: Option<&[u8]> = None;
    let mut path: Option<&[u8]> = None;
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
                P_METHOD if value.is_empty() || !value.iter().all(|&b| is_token(b)) => return Err(bad()),
                P_METHOD => method = Some(value),
                P_SCHEME if !is_scheme(value) => return Err(bad()),
                P_AUTHORITY => authority = Some(value),
                // Whatever goes on over HTTP/1.1 stands in a request line there.
                P_PATH if !(value.starts_with(b"/") || value == b"*") || value.iter().any(|b| !b.is_ascii_graphic() || *b == b'#') => {
                    return Err(bad());
                }
                P_PATH => path = Some(value),
                P_PROTOCOL if value.is_empty() || !value.iter().all(|&b| is_token(b) || b == b'/') => {
                    return Err(bad());
                }
                P_STATUS if !(value.len() == 3 && value[0] != b'0' && value.iter().all(u8::is_ascii_digit)) => {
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
            b"te" if !is_request || value != b"trailers" => return Err(bad()),
            b"host" if host.is_some() => return Err(bad()),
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
            if path == Some(b"*") && method != Some(b"OPTIONS") {
                return Err(bad());
            }
            if !authority.is_none_or(is_valid_host) {
                return Err(bad());
            }
            if !host.is_none_or(|h| h.is_empty() || is_valid_host(h)) {
                return Err(bad());
            }
            if disagree(authority, host) {
                return Err(bad());
            }
        }
        MessageKind::ConnectRequest => {
            if seen != P_METHOD | P_AUTHORITY
                || method != Some(b"CONNECT")
                || !authority.is_some_and(is_valid_connect_authority)
                || disagree(authority, host)
            {
                return Err(bad());
            }
        }
        MessageKind::ExtendedConnect => {
            if seen != P_EXTENDED
                || method != Some(b"CONNECT")
                || path == Some(b"*")
                || !authority.is_some_and(is_valid_host)
                || disagree(authority, host)
            {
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

/// Strict `host [ ":" port ]` matching HTTP/1.1 `Host` rules: reg-name characters, IPv4,
/// or a valid bracketed IPv6 literal, with an optional port in `0..=65535`.
fn split_host_port(value: &[u8]) -> Option<(&[u8], Option<&[u8]>)> {
    if value.is_empty() {
        return None;
    }
    let (host, port) = if value[0] == b'[' {
        let close = value.iter().position(|&b| b == b']')?;
        let inner = std::str::from_utf8(&value[1..close]).ok()?;
        inner.parse::<std::net::Ipv6Addr>().ok()?;
        match &value[close + 1..] {
            [] => (&value[..=close], None),
            [b':', port @ ..] => (&value[..=close], Some(port)),
            _ => return None,
        }
    } else {
        match value.iter().position(|&b| b == b':') {
            Some(i) => (&value[..i], Some(&value[i + 1..])),
            None => (value, None),
        }
    };
    if host.first() != Some(&b'[')
        && (host.is_empty()
            || !host.iter().all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')))
    {
        return None;
    }
    if let Some(port) = port {
        let digits_ok = !port.is_empty() && port.len() <= 5 && port.iter().all(u8::is_ascii_digit);
        if !digits_ok || port.iter().fold(0u32, |a, &d| a * 10 + u32::from(d - b'0')) > 65_535 {
            return None;
        }
    }
    Some((host, port))
}

fn is_valid_host(value: &[u8]) -> bool {
    split_host_port(value).is_some()
}

fn is_valid_connect_authority(value: &[u8]) -> bool {
    matches!(split_host_port(value), Some((_, Some(_))))
}

/// RFC 3986 section 3.1.
fn is_scheme(value: &[u8]) -> bool {
    value.first().is_some_and(u8::is_ascii_alphabetic) && value.iter().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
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

/// No control characters but HTAB, which RFC 9110 section 5.5 has in no field (RFC 9113 section
/// 8.2.1 names the worst of them); no leading or trailing SP or HTAB. Returns `None` on violation.
fn validate_value(value: &[u8]) -> Option<()> {
    if value.iter().any(|&b| (b < 0x20 && b != b'\t') || b == 0x7f) {
        return None;
    }
    if let (Some(&first), Some(&last)) = (value.first(), value.last())
        && (matches!(first, b' ' | b'\t') || matches!(last, b' ' | b'\t'))
    {
        return None;
    }
    Some(())
}

/// A token (RFC 9110 section 5.1) without uppercase letters (RFC 9113 section 8.2.1).
fn validate_regular_name(name: &[u8]) -> Option<()> {
    (!name.is_empty() && name.iter().all(|&b| is_token(b) && !b.is_ascii_uppercase())).then_some(())
}
