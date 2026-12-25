//! Errors from building TLS configuration. Handshake and I/O failures are `io::Error`s.

use std::fmt;

/// A TLS configuration problem: bad PEM, unusable key, or an empty trust store.
#[derive(Debug)]
pub enum Error {
    /// A PEM block is malformed.
    Pem(String),
    /// The certificate PEM holds no certificate.
    MissingCertificate,
    /// The key PEM holds no private key (PKCS#8, PKCS#1 RSA or SEC1 EC).
    MissingKey,
    /// A certificate has no DNS name, so it cannot be selected by SNI.
    NoDnsName,
    /// rustls rejected the key, the certificate/key pair, or the protocol setup.
    Rustls(rustls::Error),
    /// The trust roots are empty or unusable.
    Roots(String),
    /// A cipher suite, curve or version setting that cannot be used.
    Param(String),
    /// A revocation list that is empty or does not parse.
    Crl(String),
    /// An OCSP response that may not be stapled to its certificate, and why.
    Ocsp(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Pem(e) => write!(f, "invalid PEM: {e}"),
            Error::MissingCertificate => f.write_str("no certificate in PEM input"),
            Error::MissingKey => f.write_str("no private key in PEM input"),
            Error::NoDnsName => f.write_str("certificate has no DNS subject alternative name"),
            Error::Rustls(e) => write!(f, "TLS configuration: {e}"),
            Error::Roots(e) => write!(f, "trust roots: {e}"),
            Error::Param(e) => write!(f, "TLS parameters: {e}"),
            Error::Crl(e) => write!(f, "revocation list: {e}"),
            Error::Ocsp(e) => write!(f, "OCSP response: {e}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Rustls(e) => Some(e),
            _ => None,
        }
    }
}

impl From<rustls::Error> for Error {
    fn from(e: rustls::Error) -> Error {
        Error::Rustls(e)
    }
}
