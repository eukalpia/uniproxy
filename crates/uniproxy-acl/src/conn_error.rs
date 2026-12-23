//! Why a client connection came to nothing before its first request, as HAProxy numbers and names
//! it (`fc_err_str`, 8.2.5).

/// Why the client got no further than its PROXY header or its TLS handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnError {
    /// The client closed before it sent the first byte of its PROXY header.
    ProxyEmpty,
    /// The client left in the middle of it.
    ProxyAbort,
    ProxyTimeout,
    /// Something else came: the client is not the proxy that is expected here.
    ProxyNotHeader,
    ProxyBadHeader,
    /// The client closed before the handshake was over.
    TlsEmpty,
    /// The connection broke in the handshake.
    TlsAbort,
    TlsTimeout,
    /// The two did not agree: no common version or cipher, a certificate refused, not TLS at all.
    TlsHandshake,
}

use ConnError::*;

const TABLE: [(ConnError, i64, &str, &str); 9] = [
    (ProxyEmpty, 11, "PRX_EMPTY", "Connection closed while waiting for PROXY protocol header"),
    (ProxyAbort, 12, "PRX_ABORT", "Connection error while waiting for PROXY protocol header"),
    (ProxyTimeout, 13, "PRX_TIMEOUT", "Timeout while waiting for PROXY protocol header"),
    (ProxyNotHeader, 15, "PRX_NOT_HDR", "Received something which does not look like a PROXY protocol header"),
    (ProxyBadHeader, 16, "PRX_BAD_HDR", "Received an invalid PROXY protocol header"),
    (TlsEmpty, 24, "SSL_EMPTY", "Connection closed during SSL handshake"),
    (TlsAbort, 25, "SSL_ABORT", "Connection error during SSL handshake"),
    (TlsTimeout, 26, "SSL_TIMEOUT", "Timeout during SSL handshake"),
    (TlsHandshake, 34, "SSL_HANDSHAKE", "SSL handshake failure"),
];

impl ConnError {
    fn row(self) -> &'static (ConnError, i64, &'static str, &'static str) {
        &TABLE[self as usize]
    }

    /// `fc_err`
    pub fn id(self) -> i64 {
        self.row().1
    }

    /// `fc_err_name`
    pub fn name(self) -> &'static str {
        self.row().2
    }

    /// `fc_err_str`
    pub fn message(self) -> &'static str {
        self.row().3
    }

    /// The client went away by itself, as port scanners and the checks of load balancers do:
    /// `option dontlognull` keeps it out of the log.
    pub fn left(self) -> bool {
        matches!(self, ProxyEmpty | ProxyAbort | TlsEmpty | TlsAbort)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_error_finds_its_own_row() {
        for (error, ..) in TABLE {
            assert_eq!(error.row().0, error);
        }
        assert_eq!((TlsHandshake.id(), TlsHandshake.name(), TlsHandshake.message()), (34, "SSL_HANDSHAKE", "SSL handshake failure"));
    }
}
