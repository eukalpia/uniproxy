//! The records the proxy sends: BEGIN_REQUEST, PARAMS and STDIN.
//!
//! Everything is appended to a `Vec<u8>` that the caller owns. Body bytes are never copied:
//! [`stdin_frames`] tells the caller where each piece of the body is and gives it the header and
//! padding to put around the piece.

use core::ops::Range;

use crate::error::FcgiError;
use crate::record::{
    BEGIN_REQUEST, HEADER_LEN, MAX_CONTENT, PARAMS, RecordHeader, RequestId, STDIN, padding_for,
};
use crate::stream::Stream;

/// The responder role: the application produces the response.
pub const ROLE_RESPONDER: u16 = 1;
/// BEGIN_REQUEST flag: keep the connection open after the response.
pub const FLAG_KEEP_CONN: u8 = 1;

/// Largest length a name or a value may have: the 4-byte length form carries 31 bits.
const MAX_PAIR_PART: usize = 0x7FFF_FFFF;

/// Appends a BEGIN_REQUEST record for `id`.
pub fn begin_request(out: &mut Vec<u8>, id: RequestId, keep_conn: bool) {
    let header = RecordHeader::new(BEGIN_REQUEST, id.get(), 8);
    out.extend_from_slice(&header.to_bytes());
    out.extend_from_slice(&ROLE_RESPONDER.to_be_bytes());
    out.push(if keep_conn { FLAG_KEEP_CONN } else { 0 });
    out.extend_from_slice(&[0; 5]);
}

/// Appends the empty PARAMS record that ends the parameters.
pub(crate) fn end_params(out: &mut Vec<u8>, id: RequestId) {
    out.extend_from_slice(&RecordHeader::new(PARAMS, id.get(), 0).to_bytes());
}

/// Appends the empty STDIN record that ends the body.
pub fn end_stdin(out: &mut Vec<u8>, id: RequestId) {
    out.extend_from_slice(&RecordHeader::new(STDIN, id.get(), 0).to_bytes());
}

/// One STDIN record over a piece of the body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StdinFrame {
    /// The bytes of the body this record carries.
    pub body: Range<usize>,
    /// The record header, to be sent before the body bytes.
    pub header: [u8; HEADER_LEN],
    /// Zero bytes to send after the body bytes.
    pub padding: u8,
}

/// The STDIN records for a body of `body_len` bytes. Each record carries at most 65535 bytes.
/// The caller sends `header`, then `body[frame.body]`, then `padding` zero bytes.
pub fn stdin_frames(id: RequestId, body_len: usize) -> impl Iterator<Item = StdinFrame> {
    (0..body_len).step_by(MAX_CONTENT).map(move |start| {
        let end = (start + MAX_CONTENT).min(body_len);
        let len = end - start;
        let header = RecordHeader::new(STDIN, id.get(), len as u16);
        StdinFrame { body: start..end, header: header.to_bytes(), padding: padding_for(len) }
    })
}

/// Where the parameters of a request go.
pub(crate) trait Pairs {
    /// Writes a pair. The name is mapped (`X-Foo` is `X_FOO`); `value` is `len` bytes in pieces.
    fn pair<'v>(&mut self, name: &[&[u8]], len: usize, value: impl Iterator<Item = &'v [u8]>) -> Result<(), FcgiError>;
}

impl Pairs for Stream<'_> {
    fn pair<'v>(&mut self, name: &[&[u8]], len: usize, value: impl Iterator<Item = &'v [u8]>) -> Result<(), FcgiError> {
        let name_len: usize = name.iter().map(|p| p.len()).sum();
        if name_len > MAX_PAIR_PART || len > MAX_PAIR_PART {
            return Err(FcgiError::BadField);
        }
        put_length(self, name_len);
        put_length(self, len);
        self.name_parts(name);
        value.for_each(|piece| self.bytes(piece));
        Ok(())
    }
}

/// A length: one byte below 128, otherwise four bytes with the top bit set.
fn put_length(s: &mut Stream<'_>, len: usize) {
    if len < 0x80 {
        s.bytes(&[len as u8]);
    } else {
        let v = (len as u32) | 0x8000_0000;
        s.bytes(&v.to_be_bytes());
    }
}
