//! What a client tells of itself before its first own byte: the PROXY header of the proxy in
//! front (`proxy_protocol: accept`), and its TLS handshake.

use std::io;
use std::time::Duration;

use uniproxy_acl::conn_error::ConnError;
use uniproxy_acl::ctx::TlsSession;
use uniproxy_addr::Addr;
use uniproxy_buf::Buf;
use uniproxy_rt::{self as rt, TcpStream};
use uniproxy_tls::{Negotiated, Presented, TlsStream};

use crate::proxy_protocol::{self, ProxyError, ProxyInfo, Tlvs};

/// Who is at the two ends of a client connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ends {
    pub client: Addr,
    pub local: Option<Addr>,
}

impl Ends {
    /// What a PROXY header says about them. `LOCAL` (health checks) means the socket's own.
    fn told(self, info: ProxyInfo) -> Ends {
        match info {
            ProxyInfo::Proxied(h) => Ends { client: h.src.into(), local: Some(h.dst.into()) },
            ProxyInfo::Local => self,
        }
    }
}

/// A PROXY header that was accepted.
#[derive(Debug)]
pub struct Greeting {
    /// The ends as it names them.
    pub ends: Ends,
    pub tlvs: Tlvs,
    /// The bytes that have come after it already.
    pub rest: Option<Buf>,
}

/// Reads the client's PROXY header within `limit`.
pub async fn read_greeting(client: &TcpStream, ends: Ends, limit: Duration) -> Result<Greeting, ConnError> {
    let header = async {
        // The longest header that is accepted fits in it.
        let mut buf = rt::buf_pool().get();
        loop {
            let (got, back) = client.recv(buf).await;
            buf = back;
            if !matches!(got, Ok(n) if n > 0) {
                return Err(if buf.is_empty() { ConnError::ProxyEmpty } else { ConnError::ProxyAbort });
            }
            let parsed = proxy_protocol::parse(buf.as_slice()).map_err(|e| match e {
                ProxyError::NotProxyHeader => ConnError::ProxyNotHeader,
                _ => ConnError::ProxyBadHeader,
            })?;
            if let Some((info, len)) = parsed {
                let tlvs = proxy_protocol::fields_of(&buf.as_slice()[..len]);
                buf.advance(len);
                return Ok(Greeting { ends: ends.told(info), tlvs, rest: (!buf.is_empty()).then_some(buf) });
            }
        }
    };
    rt::timeout(limit, header).await.unwrap_or(Err(ConnError::ProxyTimeout))
}

/// What an error of [`TlsStream::accept_with`] says of the client.
pub fn handshake_error(e: &io::Error) -> ConnError {
    use io::ErrorKind::{BrokenPipe, ConnectionAborted, ConnectionReset, TimedOut, UnexpectedEof};
    match e.kind() {
        TimedOut => ConnError::TlsTimeout,
        UnexpectedEof => ConnError::TlsEmpty,
        ConnectionReset | ConnectionAborted | BrokenPipe => ConnError::TlsAbort,
        _ => ConnError::TlsHandshake,
    }
}

/// What the TLS handshake with a client has told.
#[derive(Debug, Clone, Default)]
pub struct ClientTls {
    pub sni: Option<String>,
    pub alpn: Option<Vec<u8>>,
    /// The client's verified certificate (DER), with mutual TLS.
    pub cert: Option<Vec<u8>>,
    pub session: Option<TlsSession>,
    /// The certificate that the client was shown.
    pub shown: Option<Presented>,
}

impl ClientTls {
    pub fn of(client: &TlsStream) -> ClientTls {
        ClientTls {
            sni: client.sni().map(str::to_owned),
            alpn: client.alpn().map(<[u8]>::to_vec),
            cert: client.peer_cert_der().map(|c| c.as_ref().to_vec()),
            session: client.negotiated().map(session_of),
            shown: client.presented().cloned(),
        }
    }

    pub fn own_cert(&self) -> Option<&[u8]> {
        self.shown.as_ref()?.der()
    }
}

/// The TLS session of a completed handshake, as the rules see it.
pub fn session_of(n: Negotiated) -> TlsSession {
    TlsSession { protocol: n.protocol, cipher: n.cipher, key_bits: n.key_bits, resumed: n.resumed, curve: n.curve }
}
