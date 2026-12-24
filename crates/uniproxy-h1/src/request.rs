//! Request-line parsing and request-target validation.

use crate::head::parse_fields;
use crate::lex::{Line, eq_ci, is_token, read_line};
use crate::types::Version;
use crate::{H1Error, Header, Limits, Method, Request, Status};

/// Parses a request head into `headers`.
///
/// On success the returned [`Request`] borrows the input and the header slots.
/// `headers` must hold at least as many entries as `limits.max_headers`, or the parse
/// fails with [`H1Error::TooManyHeaders`] when the request has more fields than slots.
///
/// Returns [`Status::Partial`] until the blank line that ends the head has arrived.
/// One leading CRLF before the request line is tolerated (RFC 9112 2.2).
///
/// # Errors
///
/// Returns the [`H1Error`] for the first rule the head breaks. Every error is detected
/// from the bytes seen so far, so a prefix of the input never reports a different error
/// than the whole input would.
pub fn parse_request<'b, 'h>(
    buf: &'b [u8],
    limits: &Limits,
    headers: &'h mut [Header<'b>],
) -> Result<Status<Request<'b, 'h>>, H1Error> {
    let (mut line, mut next) = match read_line(buf, 0, limits)? {
        Line::Incomplete => return Ok(Status::Partial),
        Line::Text { text, next } => (text, next),
    };
    if line.is_empty() {
        // One leading CRLF is tolerated. A second empty line is not a request line.
        (line, next) = match read_line(buf, next, limits)? {
            Line::Incomplete => return Ok(Status::Partial),
            Line::Text { text, next } => (text, next),
        };
        if line.is_empty() {
            return Err(H1Error::MalformedRequestLine);
        }
    }
    let (method, target, version) = parse_request_line(line, limits)?;

    let Some(fields) = parse_fields(buf, next, limits, &mut *headers)? else {
        return Ok(Status::Partial);
    };
    let all: &'h [Header<'b>] = headers;
    let slice = &all[..fields.count];

    let mut hosts = slice.iter().filter(|h| eq_ci(h.name, "host"));
    match (hosts.next(), hosts.next()) {
        (None, _) if version == Version::Http11 => return Err(H1Error::MissingHost),
        (Some(_), Some(_)) => return Err(H1Error::DuplicateHost),
        (Some(h), None) => check_host(h.value)?,
        _ => {}
    }

    Ok(Status::Complete {
        value: Request {
            method,
            target,
            version,
            headers: slice,
        },
        head_len: fields.head_len,
    })
}

/// Parses `method SP request-target SP HTTP-version` without the CRLF.
fn parse_request_line<'b>(
    line: &'b [u8],
    limits: &Limits,
) -> Result<(Method<'b>, &'b [u8], Version), H1Error> {
    let sp1 = line
        .iter()
        .position(|&b| b == b' ')
        .ok_or(H1Error::MalformedRequestLine)?;
    let method_token = &line[..sp1];
    if !is_token(method_token) {
        return Err(H1Error::InvalidMethod);
    }
    let rest = &line[sp1 + 1..];
    let sp2 = rest
        .iter()
        .position(|&b| b == b' ')
        .ok_or(H1Error::MalformedRequestLine)?;
    let target = &rest[..sp2];
    let version_token = &rest[sp2 + 1..];

    let method = method_from_token(method_token);
    if target.is_empty() {
        return Err(H1Error::InvalidTarget);
    }
    if version_token.contains(&b' ') {
        return Err(H1Error::MalformedRequestLine);
    }
    if target.len() > limits.max_target_len {
        return Err(H1Error::TargetTooLong);
    }
    validate_target(&method, target)?;
    let version = version_from_token(version_token)?;
    Ok((method, target, version))
}

fn method_from_token(token: &[u8]) -> Method<'_> {
    match token {
        b"GET" => Method::Get,
        b"HEAD" => Method::Head,
        b"POST" => Method::Post,
        b"PUT" => Method::Put,
        b"DELETE" => Method::Delete,
        b"CONNECT" => Method::Connect,
        b"OPTIONS" => Method::Options,
        b"TRACE" => Method::Trace,
        b"PATCH" => Method::Patch,
        other => Method::Other(other),
    }
}

/// Whether these can stand in a request line: a method that is a token, and a target in one of the
/// forms that [`parse_request`] takes. For requests that come in another way, and for those that
/// rules have changed.
pub fn check_request_line(method: &[u8], target: &[u8]) -> Result<(), H1Error> {
    if !is_token(method) {
        return Err(H1Error::InvalidMethod);
    }
    if target.is_empty() {
        return Err(H1Error::InvalidTarget);
    }
    validate_target(&method_from_token(method), target)
}

/// Checks the request-target against its form, which depends on the method.
///
/// * `CONNECT` takes authority-form only.
/// * `*` is allowed only for `OPTIONS`.
/// * Otherwise origin-form (starts with `/`) or absolute-form (`scheme://authority...`).
///
/// A `#` fragment is rejected in every form (CVE-2023-45539).
fn validate_target(method: &Method<'_>, target: &[u8]) -> Result<(), H1Error> {
    if *method == Method::Connect {
        return validate_authority(target);
    }
    if target == b"*" {
        return if *method == Method::Options {
            Ok(())
        } else {
            Err(H1Error::InvalidTarget)
        };
    }
    if target[0] == b'/' || is_absolute_form(target) {
        return check_target_bytes(target);
    }
    Err(H1Error::InvalidTarget)
}

/// Visible ASCII except `#`. Space, control characters, DEL, and obs-text are rejected.
fn check_target_bytes(target: &[u8]) -> Result<(), H1Error> {
    if target
        .iter()
        .all(|&b| (0x21..=0x7e).contains(&b) && b != b'#')
    {
        Ok(())
    } else {
        Err(H1Error::InvalidTarget)
    }
}

/// `scheme "://" authority [path]`, where the scheme is ALPHA *(ALPHA / DIGIT / "+" / "-" / ".").
fn is_absolute_form(target: &[u8]) -> bool {
    let Some(sep) = target.windows(3).position(|w| w == b"://") else {
        return false;
    };
    let scheme = &target[..sep];
    let authority_start = sep + 3;
    let scheme_ok = match scheme.split_first() {
        Some((first, rest)) => {
            first.is_ascii_alphabetic()
                && rest
                    .iter()
                    .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        }
        None => false,
    };
    let rest = &target[authority_start..];
    let (authority, after) = rest.split_at(rest.iter().position(|&b| matches!(b, b'/' | b'?' | b'#')).unwrap_or(rest.len()));
    // userinfo ("user@host") is deprecated (RFC 9110 4.2.4) and a classic way to make
    // two parsers disagree on the host. A query without a path has no origin-form.
    scheme_ok && !authority.is_empty() && check_host(authority).is_ok() && after.first() != Some(&b'?')
}

/// The proxy routes on `Host`, so anything two components could read differently is
/// rejected: only `reg-name` made of ALPHA / DIGIT / "-" / "." / "_" / "~", an IPv4
/// address, or a bracketed IPv6 literal, then an optional port 0..=65535. No
/// percent-encoding, sub-delims (",", ";", ...), userinfo, or whitespace. An empty value
/// is allowed (RFC 9112 3.2, for targets without an authority).
pub fn check_host(value: &[u8]) -> Result<(), H1Error> {
    if value.is_empty() {
        return Ok(());
    }
    let (host, port) = if value[0] == b'[' {
        let close = value.iter().position(|&b| b == b']').ok_or(H1Error::InvalidHost)?;
        let inner = &value[1..close];
        if inner.is_empty() || !inner.iter().all(|&b| b.is_ascii_hexdigit() || b == b':' || b == b'.') {
            return Err(H1Error::InvalidHost);
        }
        match &value[close + 1..] {
            [] => (&value[..=close], None),
            [b':', port @ ..] => (&value[..=close], Some(port)),
            _ => return Err(H1Error::InvalidHost),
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
        return Err(H1Error::InvalidHost);
    }
    if let Some(port) = port {
        let digits_ok = !port.is_empty() && port.len() <= 5 && port.iter().all(u8::is_ascii_digit);
        if !digits_ok || port.iter().fold(0u32, |a, &d| a * 10 + u32::from(d - b'0')) > 65_535 {
            return Err(H1Error::InvalidHost);
        }
    }
    Ok(())
}

/// `host ":" port` with an optional bracketed IPv6 host. The port is 1 to 5 digits and at most 65535.
fn validate_authority(target: &[u8]) -> Result<(), H1Error> {
    let colon = target
        .iter()
        .rposition(|&b| b == b':')
        .ok_or(H1Error::InvalidTarget)?;
    let host = &target[..colon];
    let port = &target[colon + 1..];
    if host.is_empty() {
        return Err(H1Error::InvalidTarget);
    }
    let host_bytes_ok = host
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b"-._~%!$&'()*+,;=[]:".contains(&b));
    let ipv6_ok = !host.contains(&b':') || host.first() == Some(&b'[');
    if !host_bytes_ok || !ipv6_ok {
        return Err(H1Error::InvalidTarget);
    }
    if port.is_empty() || port.len() > 5 || !port.iter().all(u8::is_ascii_digit) {
        return Err(H1Error::InvalidTarget);
    }
    let port_value = port
        .iter()
        .fold(0u32, |acc, &d| acc * 10 + u32::from(d - b'0'));
    if port_value > 65_535 {
        return Err(H1Error::InvalidTarget);
    }
    Ok(())
}

/// Maps a version token to [`Version`]. Only `HTTP/1.0` and `HTTP/1.1` are accepted.
/// Anything else is `VersionNotSupported`, which is 505.
pub(crate) fn version_from_token(token: &[u8]) -> Result<Version, H1Error> {
    match token {
        b"HTTP/1.1" => Ok(Version::Http11),
        b"HTTP/1.0" => Ok(Version::Http10),
        _ => Err(H1Error::VersionNotSupported),
    }
}
