//! Status-line parsing for responses.

use crate::head::parse_fields;
use crate::lex::{Line, is_field_value_byte, read_line};
use crate::request::version_from_token;
use crate::{H1Error, Header, Limits, Response, Status};

/// Parses a response head into `headers`.
///
/// Unlike requests, a leading CRLF is not tolerated: the status line must come first.
/// Returns [`Status::Partial`] until the blank line that ends the head has arrived.
///
/// # Errors
///
/// Returns the [`H1Error`] for the first rule the head breaks.
pub fn parse_response<'b, 'h>(
    buf: &'b [u8],
    limits: &Limits,
    headers: &'h mut [Header<'b>],
) -> Result<Status<Response<'b, 'h>>, H1Error> {
    let (line, next) = match read_line(buf, 0, limits)? {
        Line::Incomplete => return Ok(Status::Partial),
        Line::Text { text, next } => (text, next),
    };
    let (version, status, reason) = parse_status_line(line)?;

    let Some(fields) = parse_fields(buf, next, limits, &mut *headers)? else {
        return Ok(Status::Partial);
    };
    let all: &'h [Header<'b>] = headers;
    Ok(Status::Complete {
        value: Response {
            version,
            status,
            reason,
            headers: &all[..fields.count],
        },
        head_len: fields.head_len,
    })
}

/// Parses `HTTP-version SP status-code SP [reason-phrase]` without the CRLF.
fn parse_status_line(line: &[u8]) -> Result<(crate::Version, u16, &[u8]), H1Error> {
    let sp1 = line
        .iter()
        .position(|&b| b == b' ')
        .ok_or(H1Error::MalformedStatusLine)?;
    let version = version_from_token(&line[..sp1])?;

    let rest = &line[sp1 + 1..];
    // The code is exactly three bytes and must be followed by SP, even when the
    // reason phrase is empty.
    if rest.len() < 4 || rest[3] != b' ' {
        return Err(H1Error::MalformedStatusLine);
    }
    let digits = &rest[..3];
    if !digits.iter().all(u8::is_ascii_digit) {
        return Err(H1Error::InvalidStatusCode);
    }
    let status = u16::from(digits[0] - b'0') * 100
        + u16::from(digits[1] - b'0') * 10
        + u16::from(digits[2] - b'0');
    if !(100..=999).contains(&status) {
        return Err(H1Error::InvalidStatusCode);
    }

    let reason = &rest[4..];
    if !reason.iter().all(|&b| is_field_value_byte(b)) {
        return Err(H1Error::InvalidReasonPhrase);
    }
    Ok((version, status, reason))
}
