//! Record framing: the 8-byte header that starts every FastCGI record (FastCGI 1.0, section 3.3).

/// The only protocol version.
pub const VERSION: u8 = 1;
/// Size of a record header in bytes.
pub const HEADER_LEN: usize = 8;
/// Largest content of one record.
pub const MAX_CONTENT: usize = 0xFFFF;

pub const BEGIN_REQUEST: u8 = 1;
pub const END_REQUEST: u8 = 3;
pub const PARAMS: u8 = 4;
pub const STDIN: u8 = 5;
pub const STDOUT: u8 = 6;
pub const STDERR: u8 = 7;

/// The request id of a management record. Requests use ids from 1 up.
pub const MANAGEMENT_ID: u16 = 0;

/// A request id. Zero is the management id, so it cannot name a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RequestId(core::num::NonZeroU16);

impl RequestId {
    /// The id, or `None` for zero.
    pub fn new(id: u16) -> Option<Self> {
        core::num::NonZeroU16::new(id).map(RequestId)
    }

    /// The id of the only request on a connection.
    pub const ONE: RequestId = RequestId(core::num::NonZeroU16::MIN);

    /// The id as a number.
    pub fn get(self) -> u16 {
        self.0.get()
    }
}

/// A record header as it is on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordHeader {
    /// Always 1 on a valid record.
    pub version: u8,
    /// The record type.
    pub kind: u8,
    /// The request id; zero for management records.
    pub request_id: u16,
    /// Bytes of content after the header.
    pub content_len: u16,
    /// Bytes of padding after the content.
    pub padding_len: u8,
}

impl RecordHeader {
    /// A header for `kind` with `content_len` bytes of content, padded to a multiple of 8.
    pub fn new(kind: u8, request_id: u16, content_len: u16) -> Self {
        RecordHeader { version: VERSION, kind, request_id, content_len, padding_len: padding_for(usize::from(content_len)) }
    }

    /// The 8 bytes of the header.
    pub fn to_bytes(self) -> [u8; HEADER_LEN] {
        let id = self.request_id.to_be_bytes();
        let len = self.content_len.to_be_bytes();
        [self.version, self.kind, id[0], id[1], len[0], len[1], self.padding_len, 0]
    }

    /// Reads a header. Every 8-byte value is a header; the caller checks what it means.
    pub fn from_bytes(b: &[u8; HEADER_LEN]) -> Self {
        RecordHeader {
            version: b[0],
            kind: b[1],
            request_id: u16::from_be_bytes([b[2], b[3]]),
            content_len: u16::from_be_bytes([b[4], b[5]]),
            padding_len: b[6],
        }
    }
}

/// Padding that makes `content_len` a multiple of 8.
pub fn padding_for(content_len: usize) -> u8 {
    let rem = content_len % 8;
    if rem == 0 { 0 } else { (8 - rem) as u8 }
}
