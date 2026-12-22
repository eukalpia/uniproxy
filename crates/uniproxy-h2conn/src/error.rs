//! Errors returned to the caller.

use std::fmt;

use uniproxy_h2::ErrorCode;

/// The connection has failed and was closed with a GOAWAY. The GOAWAY is in
/// `pending_output` and must still be flushed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnError {
    /// The code sent in the GOAWAY frame.
    pub code: ErrorCode,
    /// A fixed description for logs. Never contains peer data.
    pub reason: &'static str,
}

impl fmt::Display for ConnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "connection closed with {:?}: {}", self.code, self.reason)
    }
}

impl std::error::Error for ConnError {}

/// A call from the application that cannot be carried out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendError {
    /// The connection is closed or closing with an error.
    Closed,
    /// The stream is unknown, already finished, or not open for sending.
    StreamNotOpen,
    /// DATA was offered before the HEADERS.
    HeadersNotSent,
    /// Trailers were offered without END_STREAM.
    TrailersMustEndStream,
    /// No stream can be opened now: too many are open, the connection is going away, or its
    /// stream ids are used up.
    NoCapacity,
    /// The fields are not valid for this head or trailers (RFC 9113 8.2, 8.3).
    InvalidFields,
    /// The fields exceed the peer's SETTINGS_MAX_HEADER_LIST_SIZE.
    HeaderListTooLarge,
    /// A value does not fit on the wire.
    Encode(uniproxy_h2::frame::EncodeError),
}

impl fmt::Display for SendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Closed => "connection is closed",
            Self::StreamNotOpen => "stream is not open for sending",
            Self::HeadersNotSent => "DATA before HEADERS",
            Self::TrailersMustEndStream => "trailers must end the stream",
            Self::NoCapacity => "no stream can be opened now",
            Self::InvalidFields => "invalid fields",
            Self::HeaderListTooLarge => "header list exceeds the peer limit",
            Self::Encode(e) => return write!(f, "{e}"),
        };
        f.write_str(s)
    }
}

impl std::error::Error for SendError {}
