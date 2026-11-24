//! Parsed message types. Every slice borrows from the input buffer.

/// The request method.
///
/// Known methods are matched case-sensitively, as RFC 9110 requires. Any other
/// valid token is kept as [`Method::Other`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method<'b> {
    /// `GET`
    Get,
    /// `HEAD`
    Head,
    /// `POST`
    Post,
    /// `PUT`
    Put,
    /// `DELETE`
    Delete,
    /// `CONNECT`
    Connect,
    /// `OPTIONS`
    Options,
    /// `TRACE`
    Trace,
    /// `PATCH`
    Patch,
    /// Any other valid method token, as sent.
    Other(&'b [u8]),
}

/// HTTP version. Only 1.0 and 1.1 are accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Version {
    /// `HTTP/1.0`
    Http10,
    /// `HTTP/1.1`
    Http11,
}

/// One header field. `value` has optional whitespace (SP and HTAB) trimmed from both ends.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Header<'b> {
    /// Field name, as sent (case preserved).
    pub name: &'b [u8],
    /// Field value with OWS trimmed.
    pub value: &'b [u8],
}

/// A parsed request head. The body is not included.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Request<'b, 'h> {
    /// The request method.
    pub method: Method<'b>,
    /// The request-target, as sent.
    pub target: &'b [u8],
    /// The HTTP version.
    pub version: Version,
    /// Header fields in wire order.
    pub headers: &'h [Header<'b>],
}

/// A parsed response head. The body is not included.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Response<'b, 'h> {
    /// The HTTP version.
    pub version: Version,
    /// The status code, 100 to 999.
    pub status: u16,
    /// The reason phrase, possibly empty.
    pub reason: &'b [u8],
    /// Header fields in wire order.
    pub headers: &'h [Header<'b>],
}

/// Result of a parse that may need more input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status<T> {
    /// The head is complete.
    Complete {
        /// The parsed head.
        value: T,
        /// Number of input bytes the head occupies, including the blank line.
        head_len: usize,
    },
    /// The head is not complete yet. Feed more bytes and parse again.
    Partial,
}

/// How a message body is framed (RFC 9112 section 6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyKind {
    /// No body follows the head.
    None,
    /// A body of exactly this many bytes.
    Length(u64),
    /// A body framed with `chunked`. Use [`crate::ChunkedDecoder`].
    Chunked,
    /// A response body that ends when the connection closes.
    UntilClose,
}
