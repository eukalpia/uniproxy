//! Error type shared by the codec, the table model and the session.

use std::fmt;

/// Why a byte string, a message, or a configuration value was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The buffer ends before the encoded value is complete. Not a protocol violation on
    /// its own: a stream reader waits for more bytes.
    Truncated,
    /// An encoded integer needs more than 64 bits (HAProxy's `intdecode` gives up here).
    Overflow,
    /// The peer violated the protocol (bad length, bad key, bad layout, ...).
    Malformed(&'static str),
    /// A size bound was exceeded (message body, table count, name length, ...).
    TooLarge(&'static str),
    /// A local value (table or peer name, table definition, value shape) is invalid.
    Config(&'static str),
    /// A value does not match its table definition (key length, value shape or type).
    Shape(&'static str),
    /// A table store is at its entry bound.
    Full,
    /// More than the allowed number of tables on one session.
    TooManyTables,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Truncated => f.write_str("input truncated"),
            Error::Overflow => f.write_str("encoded integer exceeds 64 bits"),
            Error::Malformed(what) => write!(f, "malformed peers message: {what}"),
            Error::TooLarge(what) => write!(f, "peers size limit exceeded: {what}"),
            Error::Config(what) => write!(f, "invalid peers configuration: {what}"),
            Error::Shape(what) => write!(f, "value does not match table definition: {what}"),
            Error::Full => f.write_str("table is full"),
            Error::TooManyTables => f.write_str("too many tables"),
        }
    }
}

impl std::error::Error for Error {}
