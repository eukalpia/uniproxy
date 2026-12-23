//! Error codes (RFC 9114 section 8.1, RFC 9204 section 6) and the errors of the API.

use std::fmt;

/// A 62-bit error code of HTTP/3 or QPACK. Codes this crate does not name are kept as they
/// are, because the peer chooses them and they are only carried back, never acted on.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ErrorCode(pub u64);

impl ErrorCode {
    pub const H3_NO_ERROR: Self = Self(0x0100);
    pub const H3_GENERAL_PROTOCOL_ERROR: Self = Self(0x0101);
    pub const H3_INTERNAL_ERROR: Self = Self(0x0102);
    pub const H3_STREAM_CREATION_ERROR: Self = Self(0x0103);
    pub const H3_CLOSED_CRITICAL_STREAM: Self = Self(0x0104);
    pub const H3_FRAME_UNEXPECTED: Self = Self(0x0105);
    pub const H3_FRAME_ERROR: Self = Self(0x0106);
    pub const H3_EXCESSIVE_LOAD: Self = Self(0x0107);
    pub const H3_ID_ERROR: Self = Self(0x0108);
    pub const H3_SETTINGS_ERROR: Self = Self(0x0109);
    pub const H3_MISSING_SETTINGS: Self = Self(0x010a);
    pub const H3_REQUEST_REJECTED: Self = Self(0x010b);
    pub const H3_REQUEST_CANCELLED: Self = Self(0x010c);
    pub const H3_REQUEST_INCOMPLETE: Self = Self(0x010d);
    pub const H3_MESSAGE_ERROR: Self = Self(0x010e);
    pub const H3_CONNECT_ERROR: Self = Self(0x010f);
    pub const H3_VERSION_FALLBACK: Self = Self(0x0110);
    pub const QPACK_DECOMPRESSION_FAILED: Self = Self(0x0200);
    pub const QPACK_ENCODER_STREAM_ERROR: Self = Self(0x0201);
    pub const QPACK_DECODER_STREAM_ERROR: Self = Self(0x0202);
}

impl fmt::Debug for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match *self {
            Self::H3_NO_ERROR => "H3_NO_ERROR",
            Self::H3_GENERAL_PROTOCOL_ERROR => "H3_GENERAL_PROTOCOL_ERROR",
            Self::H3_INTERNAL_ERROR => "H3_INTERNAL_ERROR",
            Self::H3_STREAM_CREATION_ERROR => "H3_STREAM_CREATION_ERROR",
            Self::H3_CLOSED_CRITICAL_STREAM => "H3_CLOSED_CRITICAL_STREAM",
            Self::H3_FRAME_UNEXPECTED => "H3_FRAME_UNEXPECTED",
            Self::H3_FRAME_ERROR => "H3_FRAME_ERROR",
            Self::H3_EXCESSIVE_LOAD => "H3_EXCESSIVE_LOAD",
            Self::H3_ID_ERROR => "H3_ID_ERROR",
            Self::H3_SETTINGS_ERROR => "H3_SETTINGS_ERROR",
            Self::H3_MISSING_SETTINGS => "H3_MISSING_SETTINGS",
            Self::H3_REQUEST_REJECTED => "H3_REQUEST_REJECTED",
            Self::H3_REQUEST_CANCELLED => "H3_REQUEST_CANCELLED",
            Self::H3_REQUEST_INCOMPLETE => "H3_REQUEST_INCOMPLETE",
            Self::H3_MESSAGE_ERROR => "H3_MESSAGE_ERROR",
            Self::H3_CONNECT_ERROR => "H3_CONNECT_ERROR",
            Self::H3_VERSION_FALLBACK => "H3_VERSION_FALLBACK",
            Self::QPACK_DECOMPRESSION_FAILED => "QPACK_DECOMPRESSION_FAILED",
            Self::QPACK_ENCODER_STREAM_ERROR => "QPACK_ENCODER_STREAM_ERROR",
            Self::QPACK_DECODER_STREAM_ERROR => "QPACK_DECODER_STREAM_ERROR",
            ErrorCode(other) => return write!(f, "ErrorCode({other:#x})"),
        };
        f.write_str(name)
    }
}

/// The connection has failed. An [`crate::Event::ConnectionError`] and a
/// [`crate::Output::Close`] were queued with the same code and reason.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnError {
    /// The code to close the connection with.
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
    /// Only a client opens requests.
    NotClient,
    /// The stream is unknown, finished, or not open for sending.
    StreamNotOpen,
    /// DATA or trailers were offered before the head.
    HeadersNotSent,
    /// Trailers were offered without `end_stream`.
    TrailersMustEndStream,
    /// No stream can be opened now: too many are open, the peer or we are shutting down, or the
    /// peer's GOAWAY says so.
    NoCapacity,
    /// The output is full. Drain it with `poll_output` and try again.
    Full,
    /// The fields are not valid for this head or trailers (RFC 9114 section 4.3), or an interim
    /// response was asked to end the stream, or a head was sent after the final response.
    InvalidFields,
    /// The fields exceed the peer's SETTINGS_MAX_FIELD_SECTION_SIZE.
    FieldSectionTooLarge,
    /// The message has no content (a response to HEAD, or 204 or 304 status).
    BodyNotAllowed,
    /// `:protocol` was used and the peer did not enable SETTINGS_ENABLE_CONNECT_PROTOCOL.
    ProtocolNotEnabled,
}

impl fmt::Display for SendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Closed => "connection is closed",
            Self::NotClient => "only a client opens requests",
            Self::StreamNotOpen => "stream is not open for sending",
            Self::HeadersNotSent => "content before the head",
            Self::TrailersMustEndStream => "trailers must end the stream",
            Self::NoCapacity => "no stream can be opened now",
            Self::Full => "output is full",
            Self::InvalidFields => "invalid fields",
            Self::FieldSectionTooLarge => "field section exceeds the peer limit",
            Self::BodyNotAllowed => "this message has no content",
            Self::ProtocolNotEnabled => "the peer did not enable extended CONNECT",
        };
        f.write_str(s)
    }
}

impl std::error::Error for SendError {}
