//! Writes a record stream into a `Vec<u8>`: one open record at a time, closed when it is full.
//!
//! The content of a stream may run over several records (a parameter may be split between two
//! PARAMS records), so bytes are written in pieces and a record is only closed when it is full
//! or when the caller finishes.

use crate::record::{HEADER_LEN, MAX_CONTENT, RecordHeader};

pub(crate) struct Stream<'o> {
    out: &'o mut Vec<u8>,
    kind: u8,
    request_id: u16,
    /// Where the open record's header starts in `out`, and its content length so far.
    open: Option<(usize, usize)>,
}

impl<'o> Stream<'o> {
    pub(crate) fn new(out: &'o mut Vec<u8>, kind: u8, request_id: u16) -> Self {
        Stream { out, kind, request_id, open: None }
    }

    /// Writes `parts` one after another as content.
    pub(crate) fn parts(&mut self, parts: &[&[u8]]) {
        for part in parts {
            self.bytes(part);
        }
    }

    /// Writes `bytes` as content, closing records as they fill up.
    pub(crate) fn bytes(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            let (start, len) = match self.open {
                Some(open) => open,
                None => {
                    let start = self.out.len();
                    self.out.extend_from_slice(&[0; HEADER_LEN]);
                    (start, 0)
                }
            };
            let take = bytes.len().min(MAX_CONTENT - len);
            self.out.extend_from_slice(&bytes[..take]);
            bytes = &bytes[take..];
            let len = len + take;
            if len == MAX_CONTENT {
                self.close_record(start, len);
                self.open = None;
            } else {
                self.open = Some((start, len));
            }
        }
    }

    /// Writes a name as content: each byte is upper-cased if it is a letter or digit and
    /// replaced by `_` otherwise. FastCGI passes parameters to the application this way, so
    /// `X-Foo` and `x_foo` both arrive as `X_FOO`. The mapping keeps the length.
    pub(crate) fn name_parts(&mut self, parts: &[&[u8]]) {
        let mut chunk = [0u8; 64];
        for part in parts {
            for piece in part.chunks(chunk.len()) {
                for (dst, &b) in chunk.iter_mut().zip(piece) {
                    *dst = normalize_byte(b);
                }
                self.bytes(&chunk[..piece.len()]);
            }
        }
    }

    /// Closes the open record, if any. The stream is complete after this.
    pub(crate) fn finish(mut self) {
        if let Some((start, len)) = self.open.take() {
            self.close_record(start, len);
        }
    }

    fn close_record(&mut self, start: usize, len: usize) {
        let header = RecordHeader::new(self.kind, self.request_id, len as u16);
        self.out[start..start + HEADER_LEN].copy_from_slice(&header.to_bytes());
        self.out.resize(self.out.len() + usize::from(header.padding_len), 0);
    }
}

/// The FastCGI name mapping for one byte.
pub(crate) fn normalize_byte(b: u8) -> u8 {
    if b.is_ascii_alphanumeric() { b.to_ascii_uppercase() } else { b'_' }
}
