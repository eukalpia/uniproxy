//! What is known about a client connection and stays the same for all its requests.

use std::net::SocketAddr;

use uniproxy_acl::ctx::TlsSession;

use crate::ctx::ConnInfo;

/// A client connection, shared by its requests (`Rc`: they never leave the thread).
#[derive(Clone, Debug)]
pub(crate) struct ClientConn {
    /// The client address: the socket's, or the one a trusted PROXY header gave.
    pub peer: SocketAddr,
    pub local: Option<SocketAddr>,
    /// `Some(sni)` on TLS connections (the SNI itself may be absent).
    pub tls: Option<Option<String>>,
    /// The ALPN protocol the handshake selected.
    pub alpn: Option<&'static [u8]>,
    pub h2: bool,
    /// The client's verified certificate (DER), with mutual TLS.
    pub cert: Option<Vec<u8>>,
    /// The negotiated TLS session; `None` on plain connections.
    pub session: Option<TlsSession>,
}

impl ClientConn {
    /// A plain HTTP/1 connection.
    pub(crate) fn plain(peer: SocketAddr, local: Option<SocketAddr>) -> ClientConn {
        ClientConn { peer, local, tls: None, alpn: None, h2: false, cert: None, session: None }
    }

    pub(crate) fn info(&self) -> ConnInfo<'_> {
        ConnInfo {
            peer: self.peer,
            local: self.local,
            tls: self.tls.as_ref(),
            alpn: self.alpn,
            client_cert: self.cert.as_deref(),
            session: self.session,
        }
    }
}
