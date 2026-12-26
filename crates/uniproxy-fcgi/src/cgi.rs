//! The head of a CGI response that the application writes to STDOUT (RFC 3875 section 6).
//!
//! The head is a list of `Name: value` lines ended by an empty line. A line ends with LF or
//! CRLF. `Status` gives the status code; without it the response is 200, or 302 when there is a
//! `Location`. `Status` is not passed on, and the other fields are, so the caller can treat the
//! result like the head of an HTTP response.
//!
//! The rules that protect the proxy are strict: a field name must be a token, a value may not
//! hold a control byte (so a bare CR or NUL cannot end the head early), and a line that starts
//! with white space is refused, not folded.

use crate::error::FcgiError;
use crate::header::{Header, is_token, name_eq};

/// Result of a parse that may need more input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status<T> {
    /// The head is complete.
    Complete {
        /// The parsed head.
        value: T,
        /// Bytes of the input the head occupies, including the empty line.
        head_len: usize,
    },
    /// The head is not complete yet. Feed more bytes and parse again.
    Partial,
}

/// A parsed CGI response head.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CgiHead<'b, 'h> {
    /// 200 to 999: an application has no way to give an interim answer or to switch protocols.
    pub status: u16,
    /// The reason phrase, possibly empty.
    pub reason: &'b [u8],
    /// The fields other than `Status`, in order.
    pub headers: &'h [Header<'b>],
}

/// Parses the CGI head at the start of `buf`. `max_head` bounds the head in bytes; `headers`
/// receives the fields, and a head with more fields than slots is an error.
///
/// # Errors
///
/// [`FcgiError::BadCgiHead`] for a malformed or unsafe head, [`FcgiError::CgiHeadTooLarge`] when
/// there is no end of the head within `max_head` bytes, and [`FcgiError::TooManyHeaders`].
pub fn parse_cgi_head<'b, 'h>(
    buf: &'b [u8],
    max_head: usize,
    headers: &'h mut [Header<'b>],
) -> Result<Status<CgiHead<'b, 'h>>, FcgiError> {
    parse(buf, max_head, headers, false)
}

/// The same for the answer of a uwsgi or SCGI application, which may begin with the status line of HTTP/1
/// instead of having a `Status`.
///
/// # Errors
///
/// Those of [`parse_cgi_head`].
pub fn parse_app_head<'b, 'h>(
    buf: &'b [u8],
    max_head: usize,
    headers: &'h mut [Header<'b>],
) -> Result<Status<CgiHead<'b, 'h>>, FcgiError> {
    parse(buf, max_head, headers, true)
}

fn parse<'b, 'h>(buf: &'b [u8], max_head: usize, headers: &'h mut [Header<'b>], may_have_line: bool) -> Result<Status<CgiHead<'b, 'h>>, FcgiError> {
    let window = &buf[..buf.len().min(max_head)];
    let mut pos = 0;
    let mut count = 0;
    let mut status: Option<(u16, &'b [u8])> = None;
    let mut has_location = false;
    let mut may_be_line = may_have_line;
    loop {
        let rest = &window[pos..];
        let Some(lf) = rest.iter().position(|&b| b == b'\n') else {
            return if buf.len() >= max_head { Err(FcgiError::CgiHeadTooLarge) } else { Ok(Status::Partial) };
        };
        let line = rest[..lf].strip_suffix(b"\r").unwrap_or(&rest[..lf]);
        pos += lf + 1;
        if line.is_empty() {
            break;
        }
        // (No field has a "/" in its name.)
        if std::mem::take(&mut may_be_line)
            && let Some(rest) = line.strip_prefix(b"HTTP/")
        {
            let [b'1', b'.', b'0' | b'1', b' ', value @ ..] = rest else { return Err(FcgiError::BadCgiHead) };
            if !is_text(value) {
                return Err(FcgiError::BadCgiHead);
            }
            status = Some(parse_status(value)?);
            continue;
        }
        if matches!(line[0], b' ' | b'\t') {
            return Err(FcgiError::BadCgiHead);
        }
        let colon = line.iter().position(|&b| b == b':').ok_or(FcgiError::BadCgiHead)?;
        let name = &line[..colon];
        if !is_token(name) {
            return Err(FcgiError::BadCgiHead);
        }
        let value = trim_ows(&line[colon + 1..]);
        if !is_text(value) {
            return Err(FcgiError::BadCgiHead);
        }
        if name_eq(name, b"Status") {
            if status.is_some() {
                return Err(FcgiError::BadCgiHead);
            }
            status = Some(parse_status(value)?);
            continue;
        }
        if name_eq(name, b"Location") {
            has_location = true;
        }
        let slot = headers.get_mut(count).ok_or(FcgiError::TooManyHeaders)?;
        *slot = Header { name, value };
        count += 1;
    }
    let (status, reason) = status.unwrap_or(if has_location { (302, &b"Found"[..]) } else { (200, &b"OK"[..]) });
    let headers: &'h [Header<'b>] = headers;
    Ok(Status::Complete {
        value: CgiHead { status, reason, headers: &headers[..count] },
        head_len: pos,
    })
}

/// Whether there is no control byte in it.
fn is_text(value: &[u8]) -> bool {
    !value.iter().any(|&b| (b < 0x20 && b != b'\t') || b == 0x7F)
}

/// `NNN` or `NNN reason`, with the reason after one space.
fn parse_status(value: &[u8]) -> Result<(u16, &[u8]), FcgiError> {
    if value.len() < 3 || !value[..3].iter().all(u8::is_ascii_digit) {
        return Err(FcgiError::BadCgiHead);
    }
    let code = u16::from(value[0] - b'0') * 100 + u16::from(value[1] - b'0') * 10 + u16::from(value[2] - b'0');
    if code < 200 {
        return Err(FcgiError::BadCgiHead);
    }
    match value.get(3) {
        None => Ok((code, b"")),
        Some(b' ') => Ok((code, &value[4..])),
        Some(_) => Err(FcgiError::BadCgiHead),
    }
}

fn trim_ows(mut v: &[u8]) -> &[u8] {
    while let [first, rest @ ..] = v {
        if *first == b' ' || *first == b'\t' { v = rest } else { break }
    }
    while let [rest @ .., last] = v {
        if *last == b' ' || *last == b'\t' { v = rest } else { break }
    }
    v
}
