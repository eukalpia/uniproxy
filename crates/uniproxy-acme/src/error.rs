//! Errors for the ACME client.

use std::fmt;
use std::io;

/// Everything that can go wrong in the client.
#[derive(Debug)]
pub enum Error {
    /// The configuration or an argument is unusable (bad URL, bad name, terms not accepted).
    Config(String),
    /// Network or socket failure.
    Io(io::Error),
    /// TLS configuration or handshake failure toward the CA.
    Tls(String),
    /// The CA sent something that is not valid HTTP/1.1 or not the JSON we expect.
    Protocol(String),
    /// A request took longer than the configured timeout.
    Timeout,
    /// The CA answered with an RFC 7807 problem document (`urn:ietf:params:acme:error:*`).
    Problem(Problem),
    /// The CA answered with an unexpected status and no problem document.
    Status { status: u16, body: String },
    /// The order or an authorization reached `invalid`, or a challenge failed.
    Failed(String),
    /// The order did not reach a final state before the deadline.
    Deadline,
    /// A key, CSR or certificate could not be created or parsed.
    Crypto(String),
    /// Writing or reading the state directory failed.
    Storage(String, io::Error),
}

/// An RFC 7807 problem document as sent by an ACME server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    /// The `type` URI, for example `urn:ietf:params:acme:error:badNonce`.
    pub kind: String,
    /// Human-readable detail from the server.
    pub detail: String,
    /// The HTTP status the problem arrived with.
    pub status: u16,
}

impl Problem {
    /// True for `badNonce`: the request is safe to retry with the new `Replay-Nonce`.
    pub fn is_bad_nonce(&self) -> bool {
        self.kind == "urn:ietf:params:acme:error:badNonce"
    }

    /// True for `rateLimited`.
    pub fn is_rate_limited(&self) -> bool {
        self.kind == "urn:ietf:params:acme:error:rateLimited"
    }
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({}): {}", self.kind, self.status, self.detail)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Config(m) => write!(f, "invalid ACME configuration: {m}"),
            Error::Io(e) => write!(f, "I/O: {e}"),
            Error::Tls(m) => write!(f, "TLS: {m}"),
            Error::Protocol(m) => write!(f, "protocol: {m}"),
            Error::Timeout => f.write_str("request timed out"),
            Error::Problem(p) => write!(f, "CA problem: {p}"),
            Error::Status { status, body } => write!(f, "unexpected HTTP {status}: {body}"),
            Error::Failed(m) => write!(f, "ACME failure: {m}"),
            Error::Deadline => f.write_str("ACME order did not finish before the deadline"),
            Error::Crypto(m) => write!(f, "crypto: {m}"),
            Error::Storage(what, e) => write!(f, "{what}: {e}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(e) | Error::Storage(_, e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Error {
        Error::Io(e)
    }
}
