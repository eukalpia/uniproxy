//! Header-field parsing shared by requests and responses.

use crate::lex::{Line, is_field_value_byte, is_ows, is_token, read_line, trim_ows};
use crate::{H1Error, Header, Limits};

/// Outcome of reading the field block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Fields {
    /// How many entries of the output slice were filled.
    pub(crate) count: usize,
    /// Position just after the blank line that ends the head.
    pub(crate) head_len: usize,
}

/// Parses header fields from `pos` up to and including the blank line.
///
/// Returns `Ok(None)` while the blank line has not arrived yet.
pub(crate) fn parse_fields<'b>(
    buf: &'b [u8],
    mut pos: usize,
    limits: &Limits,
    out: &mut [Header<'b>],
) -> Result<Option<Fields>, H1Error> {
    let capacity = limits.max_headers.min(out.len());
    let mut count = 0;
    loop {
        let (text, next) = match read_line(buf, pos, limits)? {
            Line::Incomplete => return Ok(None),
            Line::Text { text, next } => (text, next),
        };
        pos = next;
        if text.is_empty() {
            return Ok(Some(Fields {
                count,
                head_len: next,
            }));
        }
        if is_ows(text[0]) {
            return Err(H1Error::ObsFold);
        }
        if count == capacity {
            return Err(H1Error::TooManyHeaders);
        }
        out[count] = parse_field_line(text, limits)?;
        count += 1;
    }
}

/// Parses one `name ":" OWS value OWS` line. The line has no CRLF.
fn parse_field_line<'b>(text: &'b [u8], limits: &Limits) -> Result<Header<'b>, H1Error> {
    let colon = text
        .iter()
        .position(|&b| b == b':')
        .ok_or(H1Error::MissingColon)?;
    let name = &text[..colon];
    if name.is_empty() {
        return Err(H1Error::EmptyHeaderName);
    }
    if name.len() > limits.max_header_name_len {
        return Err(H1Error::HeaderNameTooLong);
    }
    // Whitespace before the colon is its own error. RFC 9112 5.1 says it must be rejected.
    if name.iter().any(|&b| is_ows(b)) {
        return Err(H1Error::WhitespaceBeforeColon);
    }
    if !is_token(name) {
        return Err(H1Error::InvalidHeaderName);
    }
    let value = trim_ows(&text[colon + 1..]);
    if !value.iter().all(|&b| is_field_value_byte(b)) {
        return Err(H1Error::InvalidHeaderValue);
    }
    if value.len() > limits.max_header_value_len {
        return Err(H1Error::HeaderValueTooLong);
    }
    Ok(Header { name, value })
}
