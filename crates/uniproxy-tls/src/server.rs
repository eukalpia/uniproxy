//! Server side: TLS termination for accepted TCP connections.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use rustls::ServerConfig;
use rustls::server::ServerConnection;
use uniproxy_buf::Buf;
use uniproxy_rt::TcpStream;

use crate::cert::CertStore;
use crate::engine::{Engine, with_handshake_timeout};
use crate::error::Error;

/// Builds the server configuration: TLS 1.2 and 1.3 only (rustls has no older versions and no
/// renegotiation), the `ring` provider, session tickets on, and the given ALPN protocols in
/// preference order (for example `[b"h2", b"http/1.1"]`). Empty `alpn` disables ALPN.
pub fn server_config(store: Arc<CertStore>, alpn: &[&[u8]]) -> Result<Arc<ServerConfig>, Error> {
    server_config_with(store, alpn)
}

/// Like [`server_config`] with any certificate resolver, e.g. [`crate::ReloadableCerts`].
pub fn server_config_with(
    resolver: Arc<dyn rustls::server::ResolvesServerCert>,
    alpn: &[&[u8]],
) -> Result<Arc<ServerConfig>, Error> {
    let store = resolver;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS12, &rustls::version::TLS13])?
        .with_no_client_auth()
        .with_cert_resolver(store);
    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    // Stateless tickets with randomly generated keys (rotated by process restart). Without a
    // ticketer rustls would not issue tickets; stateful session IDs are still cached.
    cfg.ticketer = rustls::crypto::ring::Ticketer::new()?;
    Ok(Arc::new(cfg))
}

/// A server-side TLS connection on top of an accepted [`TcpStream`].
///
/// `recv` and `send_all` take `&self` and may run concurrently from two futures on the same
/// thread; see the crate docs for the design. Dropping the stream closes the TCP socket without
/// close_notify; call [`TlsStream::shutdown_write`] first for a clean end.
pub struct TlsStream {
    eng: Engine,
}

impl TlsStream {
    /// Performs the server handshake. Fails with `TimedOut` if it takes longer than
    /// `handshake_timeout`, and with `InvalidData` for malformed input, unknown SNI with no
    /// default certificate, or no common protocol version or cipher.
    pub async fn accept(
        tcp: TcpStream,
        cfg: Arc<ServerConfig>,
        handshake_timeout: Duration,
    ) -> io::Result<TlsStream> {
        let conn = ServerConnection::new(cfg)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let eng = Engine::new(tcp, rustls::Connection::from(conn));
        with_handshake_timeout(handshake_timeout, eng.handshake()).await?;
        Ok(TlsStream { eng })
    }

    /// Receives plaintext into `buf`'s spare space, with the same contract as
    /// [`TcpStream::recv`]: bytes are committed to `buf`, and `Ok(0)` means the peer sent
    /// close_notify. EOF without close_notify is `Err(UnexpectedEof)`.
    pub async fn recv(&self, buf: Buf) -> (io::Result<usize>, Buf) {
        self.eng.recv(buf).await
    }

    /// Encrypts and sends all of `buf`. On return `buf` is advanced past what was sent.
    pub async fn send_all(&self, buf: Buf) -> (io::Result<()>, Buf) {
        self.eng.send_all(buf).await
    }

    /// Sends close_notify and half-closes TCP. Receiving keeps working.
    pub async fn shutdown_write(&self) -> io::Result<()> {
        self.eng.shutdown_write().await
    }

    /// The ALPN protocol agreed in the handshake, if any.
    pub fn alpn(&self) -> Option<&[u8]> {
        self.eng.info().alpn.as_deref()
    }

    /// The SNI host name the client sent, if any.
    pub fn sni(&self) -> Option<&str> {
        self.eng.info().sni.as_deref()
    }
}
