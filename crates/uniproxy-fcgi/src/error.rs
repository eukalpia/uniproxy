//! Every way a FastCGI record, a parameter list or a CGI head can be refused.

use core::fmt;

/// One rule that failed. Each variant names one rule, so a test or a log line can say which.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FcgiError {
    /// A record whose version is not 1.
    BadVersion(u8),
    /// A record type that is not allowed in this direction or at this point.
    UnexpectedRecord(u8),
    /// A record for another request, or a request record with the management id.
    BadRequestId(u16),
    /// Content length does not fit the record type.
    BadLength {
        /// The record type.
        kind: u8,
        /// The content length in the header.
        len: u16,
    },
    /// A request target that is not a usable path: not absolute, bad escapes, a control byte,
    /// or a `..` segment.
    BadPath,
    /// A method, header name or header value that cannot be sent as a parameter.
    BadField,
    /// More variables than a uwsgi request can carry.
    TooLarge,
    /// A split of the path that points outside it.
    BadSplit,
    /// A CGI head that is malformed, or that would let a value end the response head early.
    BadCgiHead,
    /// A CGI head that is longer than the limit given by the caller.
    CgiHeadTooLarge,
    /// A CGI head with more header fields than the caller has slots for.
    TooManyHeaders,
}

impl fmt::Display for FcgiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FcgiError::BadVersion(v) => write!(f, "FastCGI version {v} is not 1"),
            FcgiError::UnexpectedRecord(k) => write!(f, "unexpected FastCGI record type {k}"),
            FcgiError::BadRequestId(id) => write!(f, "FastCGI record for request id {id} is wrong"),
            FcgiError::BadLength { kind, len } => write!(f, "FastCGI record type {kind} with length {len}"),
            FcgiError::BadPath => write!(f, "request path cannot be passed to the application"),
            FcgiError::BadField => write!(f, "request field cannot be passed to the application"),
            FcgiError::TooLarge => write!(f, "request is too large for uwsgi"),
            FcgiError::BadSplit => write!(f, "path split is outside the path"),
            FcgiError::BadCgiHead => write!(f, "CGI response head is malformed"),
            FcgiError::CgiHeadTooLarge => write!(f, "CGI response head is too large"),
            FcgiError::TooManyHeaders => write!(f, "CGI response head has too many fields"),
        }
    }
}

impl core::error::Error for FcgiError {}
