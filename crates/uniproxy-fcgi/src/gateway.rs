//! Requests to applications that speak uwsgi or SCGI: the variables of a FastCGI request in another
//! wrapping, and then the body as it is. Their answer has no wrapping at all: a head
//! ([`parse_app_head`](crate::parse_app_head)), a body, and the end of the connection.
//!
//! These are applications and not files: there is no document root. `SCRIPT_NAME` is where the application
//! is mounted, and `PATH_INFO` the path below, both always there, as WSGI wants them.

use crate::error::FcgiError;
use crate::params::{Request, Text, check_paths, check_request, extra_value, write_common, write_extra, write_headers};
use crate::stream::normalize_byte;
use crate::writer::Pairs;

/// How the variables are wrapped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gateway {
    /// The uwsgi protocol. The modifiers say what kind of request it is; 0 and 0 is one for WSGI.
    Uwsgi {
        /// `modifier1`
        modifier1: u8,
        /// `modifier2`
        modifier2: u8,
    },
    /// SCGI: a netstring of names and values.
    Scgi,
}

/// All variables of a uwsgi request together: their size has 16 bits.
const UWSGI_MOST: usize = 0xFFFF;

/// (The application checks who a client is, as a server of HTTP does.)
const PASSED: &[&[u8]] = &[b"authorization"];

/// Appends what comes before the body of `req`. Where `req` has a split, its script is `SCRIPT_NAME` and may
/// be empty; without one the application has all paths.
///
/// On error `out` is cut back to its length before the call.
///
/// # Errors
///
/// [`FcgiError::BadPath`], [`FcgiError::BadSplit`] and [`FcgiError::BadField`] as for
/// [`write_params`](crate::write_params), and [`FcgiError::TooLarge`] for more than uwsgi can carry.
pub fn write_gateway(out: &mut Vec<u8>, how: Gateway, req: &Request<'_>) -> Result<(), FcgiError> {
    let start = out.len();
    let result = match how {
        Gateway::Uwsgi { modifier1, modifier2 } => uwsgi(out, [modifier1, modifier2], req),
        Gateway::Scgi => scgi(out, req),
    };
    if result.is_err() {
        out.truncate(start);
    }
    result
}

/// The head of four bytes: a modifier, the size in little endian, and the other modifier.
fn uwsgi(out: &mut Vec<u8>, [modifier1, modifier2]: [u8; 2], req: &Request<'_>) -> Result<(), FcgiError> {
    let start = out.len();
    out.extend_from_slice(&[modifier1, 0, 0, modifier2]);
    variables(&mut Uwsgi(out), req)?;
    let size = u16::try_from(out.len() - start - 4).map_err(|_| FcgiError::TooLarge)?;
    out[start + 1..start + 3].copy_from_slice(&size.to_le_bytes());
    Ok(())
}

fn scgi(out: &mut Vec<u8>, req: &Request<'_>) -> Result<(), FcgiError> {
    let mut block = Vec::with_capacity(1024);
    // CONTENT_LENGTH comes first, and there is always a SCGI.
    variables(&mut Scgi(&mut block), req)?;
    out.extend_from_slice(block.len().to_string().as_bytes());
    out.push(b':');
    out.extend_from_slice(&block);
    out.push(b',');
    Ok(())
}

fn variables(s: &mut impl Pairs, req: &Request<'_>) -> Result<(), FcgiError> {
    check_request(req)?;
    check_paths(req)?;
    let mut length = Text::new();
    length.write(req.content_length);
    let mut one = |name: &[u8], value: &[u8]| match extra_value(req, name) {
        None => s.pair(&[name], value.len(), std::iter::once(value)),
        Some(_) => Ok(()),
    };
    if extra_value(req, b"CONTENT_LENGTH").is_some() || extra_value(req, b"SCGI").is_some() {
        return Err(FcgiError::BadField); // the framing is ours
    }
    one(b"CONTENT_LENGTH", length.as_bytes())?;
    one(b"SCGI", b"1")?;
    let (script, info) = match &req.split {
        None => (&b""[..], req.path),
        Some(split) => {
            let part = |range: &std::ops::Range<usize>| req.path.get(range.clone()).ok_or(FcgiError::BadSplit);
            (part(&split.script)?, split.info.as_ref().map_or(Ok(&b""[..]), part)?)
        }
    };
    one(b"SCRIPT_NAME", script)?;
    one(b"PATH_INFO", info)?;
    if crate::split_target(req.target).1.is_none_or(<[u8]>::is_empty) {
        one(b"QUERY_STRING", b"")?;
    }
    one(b"REQUEST_SCHEME", if req.tls { b"https" } else { b"http" })?;
    write_common(s, req)?;
    write_headers(s, PASSED, req)?;
    write_extra(s, req)
}

struct Uwsgi<'o>(&'o mut Vec<u8>);

impl Pairs for Uwsgi<'_> {
    fn pair<'v>(&mut self, name: &[&[u8]], len: usize, value: impl Iterator<Item = &'v [u8]>) -> Result<(), FcgiError> {
        // (SCGI alone has a variable of that name.)
        if name == [&b"SCGI"[..]] {
            return Ok(());
        }
        let name_len: usize = name.iter().map(|p| p.len()).sum();
        // (One that is too long is refused before it is copied.)
        let (Ok(name_len), Ok(len)) = (u16::try_from(name_len), u16::try_from(len)) else { return Err(FcgiError::TooLarge) };
        self.0.extend_from_slice(&name_len.to_le_bytes());
        put_name(self.0, name);
        self.0.extend_from_slice(&len.to_le_bytes());
        value.for_each(|piece| self.0.extend_from_slice(piece));
        Ok(())
    }
}

struct Scgi<'o>(&'o mut Vec<u8>);

impl Pairs for Scgi<'_> {
    fn pair<'v>(&mut self, name: &[&[u8]], _: usize, value: impl Iterator<Item = &'v [u8]>) -> Result<(), FcgiError> {
        put_name(self.0, name);
        self.0.push(0);
        // (No value has a NUL: `check_request`.)
        value.for_each(|piece| self.0.extend_from_slice(piece));
        self.0.push(0);
        Ok(())
    }
}

fn put_name(out: &mut Vec<u8>, name: &[&[u8]]) {
    out.extend(name.iter().flat_map(|part| part.iter().map(|b| normalize_byte(*b))));
}

/// Whether a request with a head of `len` bytes might be more than uwsgi can carry: then it is worth to
/// try. (A variable is a field with nine bytes more, and the target is in three of them.)
pub fn may_be_too_large(len: usize) -> bool {
    len > UWSGI_MOST / 4
}
