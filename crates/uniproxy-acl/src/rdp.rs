//! The RDP `Cookie:` line of a connection request, for `req.rdp_cookie` (configuration.txt 7.3.5).
//!
//! Layout: TPKT (RFC 1006: version 3, reserved 0, 16-bit length that counts the TPKT header), then
//! the X.224 class 0 connection request TPDU (length indicator, code 0xE0, destination and source
//! references, class). The variable part follows the 7 fixed octets, at offset 11 of the frame,
//! and starts with `Cookie: <name>=<value>\r\n` (MS-RDPBCGR 2.2.1.1.1) when the client sends one.
//! As HAProxy does, only the first cookie is read.

use crate::wire::{Parse, Reader, Step, Stop, outcome};

/// The first cookie of the connection request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cookie<'a> {
    /// The text before `=` (the whole line if there is no `=`). Never empty.
    pub name: &'a [u8],
    /// The text after `=`, empty when there is none.
    pub value: &'a [u8],
}

const TPKT_VERSION: u8 = 3;
/// TPKT header (4) plus the fixed X.224 part (LI, code, two references, class): where the
/// variable part, and so the cookie, begins.
const COOKIE_AT: usize = 11;
const CR_TPDU: u8 = 0xe0;
const PREFIX: &[u8] = b"Cookie: ";

/// Reads the first cookie of an RDP connection request at the start of `buf`.
pub fn cookie(buf: &[u8]) -> Parse<Cookie<'_>> {
    outcome(parse(buf))
}

fn parse(buf: &[u8]) -> Step<Cookie<'_>> {
    // Header bytes are checked as they arrive, so a prefix is never more strict than the whole.
    let mut r = Reader::stream(buf);
    if r.u8()? != TPKT_VERSION {
        return Err(Stop::Invalid);
    }
    if r.u8()? != 0 {
        return Err(Stop::Invalid);
    }
    let total = usize::from(r.u16()?);
    if total < COOKIE_AT {
        return Err(Stop::Invalid);
    }
    let li = usize::from(r.u8()?);
    // The length indicator covers the rest of the X.224 header, which must lie inside the frame.
    if li < 6 || 5 + li > total {
        return Err(Stop::Invalid);
    }
    if r.u8()? != CR_TPDU {
        return Err(Stop::Invalid);
    }
    r.take(5)?; // destination and source references, class option

    // Compare the cookie prefix against what is here, then decide on the line itself.
    let rest = &buf[COOKIE_AT..];
    let known = rest.len().min(PREFIX.len());
    if rest[..known] != PREFIX[..known] {
        return Err(Stop::Invalid);
    }
    if rest.len() < PREFIX.len() {
        return Err(Stop::Partial);
    }

    // The line ends at CR LF inside the frame. Without it, the frame is either still arriving or
    // malformed.
    let end = total.min(buf.len());
    let region = &buf[COOKIE_AT..end];
    let Some(line_len) = region.windows(2).position(|w| w == b"\r\n") else {
        return Err(if buf.len() < total {
            Stop::Partial
        } else {
            Stop::Invalid
        });
    };
    let text = &region[PREFIX.len()..line_len];
    let (name, value) = match text.iter().position(|&b| b == b'=') {
        Some(eq) => (&text[..eq], &text[eq + 1..]),
        None => (text, &text[text.len()..]),
    };
    if name.is_empty() {
        return Err(Stop::Invalid);
    }
    Ok(Cookie { name, value })
}
