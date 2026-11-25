//! Errors and SPOP status codes (SPOE.txt 3.5).

use std::fmt;

/// A SPOP status code, carried by HAPROXY-DISCONNECT and AGENT-DISCONNECT frames.
///
/// Agents may define their own codes, so this is a plain number. The named constants are the
/// codes of SPOE.txt 3.5.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct StatusCode(pub u32);

impl StatusCode {
    /// No error.
    pub const NORMAL: StatusCode = StatusCode(0);
    /// I/O error.
    pub const IO: StatusCode = StatusCode(1);
    /// A timeout occurred.
    pub const TIMEOUT: StatusCode = StatusCode(2);
    /// Frame is too big.
    pub const TOO_BIG: StatusCode = StatusCode(3);
    /// Invalid frame received.
    pub const INVALID: StatusCode = StatusCode(4);
    /// `version` value not found.
    pub const NO_VERSION: StatusCode = StatusCode(5);
    /// `max-frame-size` value not found.
    pub const NO_FRAME_SIZE: StatusCode = StatusCode(6);
    /// `capabilities` value not found.
    pub const NO_CAPABILITIES: StatusCode = StatusCode(7);
    /// Unsupported version.
    pub const BAD_VERSION: StatusCode = StatusCode(8);
    /// `max-frame-size` too big or too small.
    pub const BAD_FRAME_SIZE: StatusCode = StatusCode(9);
    /// Payload fragmentation is not supported.
    pub const FRAGMENTATION_NOT_SUPPORTED: StatusCode = StatusCode(10);
    /// Invalid interlaced frames.
    pub const INTERLACED_FRAMES: StatusCode = StatusCode(11);
    /// Frame-id not found (it matches no referenced frame).
    pub const FRAME_ID_NOT_FOUND: StatusCode = StatusCode(12);
    /// Resource allocation error.
    pub const RESOURCE: StatusCode = StatusCode(13);
    /// An unknown error occurred.
    pub const UNKNOWN: StatusCode = StatusCode(99);

    /// The description from the SPOE.txt table, or `None` for codes the table does not list.
    pub fn description(self) -> Option<&'static str> {
        Some(match self.0 {
            0 => "normal (no error occurred)",
            1 => "I/O error",
            2 => "a timeout occurred",
            3 => "frame is too big",
            4 => "invalid frame received",
            5 => "version value not found",
            6 => "max-frame-size value not found",
            7 => "capabilities value not found",
            8 => "unsupported version",
            9 => "max-frame-size too big or too small",
            10 => "payload fragmentation is not supported",
            11 => "invalid interlaced frames",
            12 => "frame-id not found (it does not match any referenced frame)",
            13 => "resource allocation error",
            99 => "an unknown error occurred",
            _ => return None,
        })
    }
}

/// A codec or protocol error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The input ended before a field was complete.
    Truncated,
    /// The bytes are not valid SPOP (bad type id, bad count, inconsistent length, ...).
    Malformed(&'static str),
    /// A frame length exceeds the negotiated max-frame-size.
    FrameTooBig {
        /// The length the frame announced (frame body, without the 4-byte prefix).
        len: u64,
        /// The limit in force.
        max: u32,
    },
    /// The FIN flag is clear: payload fragmentation, which HAProxy 3.x refuses.
    Fragmented,
    /// A protocol rule outside the frame layer was broken; `status` is what to report.
    Protocol {
        /// Status code to send in DISCONNECT.
        status: StatusCode,
        /// Human-readable reason.
        reason: &'static str,
    },
}

impl Error {
    /// The SPOP status code that describes this error on the wire.
    pub fn status(&self) -> StatusCode {
        match self {
            Error::Truncated | Error::Malformed(_) => StatusCode::INVALID,
            Error::FrameTooBig { .. } => StatusCode::BAD_FRAME_SIZE,
            Error::Fragmented => StatusCode::FRAGMENTATION_NOT_SUPPORTED,
            Error::Protocol { status, .. } => *status,
        }
    }

    /// A short reason for logs and for the DISCONNECT message.
    pub fn reason(&self) -> &'static str {
        match self {
            Error::Truncated => "truncated input",
            Error::Malformed(text) => text,
            Error::FrameTooBig { .. } => "frame is longer than max-frame-size",
            Error::Fragmented => "payload fragmentation is not supported",
            Error::Protocol { reason, .. } => reason,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} (status {})", self.reason(), self.status().0)
    }
}

impl std::error::Error for Error {}
