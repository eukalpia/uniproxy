//! Error codes and error scopes (RFC 9113 section 5.4 and 7).

use std::fmt;

/// A 32-bit HTTP/2 error code. Unknown codes are representable on purpose:
/// RFC 9113 section 7 says they must be treated as INTERNAL_ERROR by the
/// implementation, but they must still be carried on the wire unchanged.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ErrorCode(pub u32);

impl ErrorCode {
    pub const NO_ERROR: Self = Self(0x0);
    pub const PROTOCOL_ERROR: Self = Self(0x1);
    pub const INTERNAL_ERROR: Self = Self(0x2);
    pub const FLOW_CONTROL_ERROR: Self = Self(0x3);
    pub const SETTINGS_TIMEOUT: Self = Self(0x4);
    pub const STREAM_CLOSED: Self = Self(0x5);
    pub const FRAME_SIZE_ERROR: Self = Self(0x6);
    pub const REFUSED_STREAM: Self = Self(0x7);
    pub const CANCEL: Self = Self(0x8);
    pub const COMPRESSION_ERROR: Self = Self(0x9);
    pub const CONNECT_ERROR: Self = Self(0xa);
    pub const ENHANCE_YOUR_CALM: Self = Self(0xb);
    pub const INADEQUATE_SECURITY: Self = Self(0xc);
    pub const HTTP_1_1_REQUIRED: Self = Self(0xd);
}

impl fmt::Debug for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match *self {
            Self::NO_ERROR => "NO_ERROR",
            Self::PROTOCOL_ERROR => "PROTOCOL_ERROR",
            Self::INTERNAL_ERROR => "INTERNAL_ERROR",
            Self::FLOW_CONTROL_ERROR => "FLOW_CONTROL_ERROR",
            Self::SETTINGS_TIMEOUT => "SETTINGS_TIMEOUT",
            Self::STREAM_CLOSED => "STREAM_CLOSED",
            Self::FRAME_SIZE_ERROR => "FRAME_SIZE_ERROR",
            Self::REFUSED_STREAM => "REFUSED_STREAM",
            Self::CANCEL => "CANCEL",
            Self::COMPRESSION_ERROR => "COMPRESSION_ERROR",
            Self::CONNECT_ERROR => "CONNECT_ERROR",
            Self::ENHANCE_YOUR_CALM => "ENHANCE_YOUR_CALM",
            Self::INADEQUATE_SECURITY => "INADEQUATE_SECURITY",
            Self::HTTP_1_1_REQUIRED => "HTTP_1_1_REQUIRED",
            ErrorCode(other) => return write!(f, "ErrorCode({other:#x})"),
        };
        f.write_str(name)
    }
}

/// A 31-bit stream identifier. The reserved high bit is masked off on parse.
pub type StreamId = u32;

/// Scope of an error: the whole connection, or a single stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    Connection,
    Stream(StreamId),
}

/// A protocol violation with the code the RFC mandates for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct H2Error {
    pub kind: ErrorKind,
    pub code: ErrorCode,
}

impl H2Error {
    pub const fn connection(code: ErrorCode) -> Self {
        Self {
            kind: ErrorKind::Connection,
            code,
        }
    }

    pub const fn stream(stream_id: StreamId, code: ErrorCode) -> Self {
        Self {
            kind: ErrorKind::Stream(stream_id),
            code,
        }
    }
}

impl fmt::Display for H2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.kind {
            ErrorKind::Connection => write!(f, "connection error {:?}", self.code),
            ErrorKind::Stream(id) => write!(f, "stream {id} error {:?}", self.code),
        }
    }
}

impl std::error::Error for H2Error {}
