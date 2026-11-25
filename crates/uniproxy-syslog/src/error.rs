//! Error type for configuration and setup. Sending never returns an error; it counts instead.

use std::fmt;
use std::io;

/// Errors from parsing a `log` directive, creating rings or opening sockets.
#[derive(Debug)]
pub enum Error {
    /// The directive or one of its arguments is not valid. The message says which one.
    Config(String),
    /// A `ring@<name>` target refers to a ring that was never created.
    NoSuchRing(String),
    /// Opening a socket failed.
    Io(io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Config(msg) => write!(f, "{msg}"),
            Error::NoSuchRing(name) => write!(f, "no ring named '{name}'"),
            Error::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

pub(crate) fn config(msg: impl Into<String>) -> Error {
    Error::Config(msg.into())
}
