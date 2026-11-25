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
    server_config_with(store, alpn, TLS_1_2_AND_UP)
}

/// Protocol versions for a server that accepts TLS 1.2 and newer (the default).
pub const TLS_1_2_AND_UP: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS12, &rustls::version::TLS13];

/// Protocol versions for a server that accepts TLS 1.3 only (`tls.min_version: "1.3"`).
pub const TLS_1_3_ONLY: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];

/// Like [`server_config`] with any certificate resolver, e.g. [`crate::ReloadableCerts`], and
/// the protocol versions to accept ([`TLS_1_2_AND_UP`] or [`TLS_1_3_ONLY`]).
pub fn server_config_with(
    resolver: Arc<dyn rustls::server::ResolvesServerCert>,
    alpn: &[&[u8]],
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Result<Arc<ServerConfig>, Error> {
    let store = resolver;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)?
        .with_no_client_auth()
        .with_cert_resolver(store);
    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    // Stateless tickets with randomly generated keys (rotated by process restart). Without a
    // ticketer rustls would not issue tickets; stateful session IDs are still cached.
    cfg.ticketer = rustls::crypto::ring::Ticketer::new()?;
    Ok(Arc::new(cfg))
}

/// Like [`server_config_with`], and also asks for a client certificate signed by one of the
/// CAs in `ca_pem` (mutual TLS). `required`: a client without a valid certificate fails the
/// handshake; otherwise it may connect without one (and then has none). `versions`: as in
/// [`server_config_with`].
pub fn server_config_client_auth(
    resolver: Arc<dyn rustls::server::ResolvesServerCert>,
    alpn: &[&[u8]],
    ca_pem: &[u8],
    required: bool,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Result<Arc<ServerConfig>, Error> {
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    let mut roots = rustls::RootCertStore::empty();
    let mut n = 0;
    for der in CertificateDer::pem_slice_iter(ca_pem) {
        roots.add(der.map_err(|e| Error::Pem(e.to_string()))?)?;
        n += 1;
    }
    if n == 0 {
        return Err(Error::Roots("no CA certificate in the client CA file".into()));
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut builder = rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone());
    if !required {
        builder = builder.allow_unauthenticated();
    }
    let verifier = builder.build().map_err(|e| Error::Roots(e.to_string()))?;
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)?
        .with_client_cert_verifier(verifier)
        .with_cert_resolver(resolver);
    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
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

    /// Like [`TlsStream::accept`], but the configuration is chosen after the ClientHello, from
    /// its SNI (`None` without one): per-site client authentication, ALPN or protocols.
    pub async fn accept_with(
        tcp: TcpStream,
        choose: impl FnOnce(Option<&str>) -> Arc<ServerConfig>,
        handshake_timeout: Duration,
    ) -> io::Result<TlsStream> {
        let fut = async {
            let mut acceptor = rustls::server::Acceptor::default();
            let mut buf = uniproxy_rt::buf_pool().get();
            let accepted = loop {
                let (r, b) = tcp.recv(buf).await;
                buf = b;
                match r {
                    Ok(n) if n > 0 => {}
                    Ok(_) => return Err(io::Error::from(io::ErrorKind::UnexpectedEof)),
                    Err(e) => return Err(e),
                }
                let mut data = buf.as_slice();
                while !data.is_empty() {
                    if acceptor.read_tls(&mut data)? == 0 {
                        // rustls would buffer no more: a ClientHello this large is refused.
                        return Err(io::Error::new(io::ErrorKind::InvalidData, "ClientHello too large"));
                    }
                }
                buf.clear();
                match acceptor.accept() {
                    Ok(Some(a)) => break a,
                    Ok(None) => {} // the ClientHello is not complete yet
                    Err((e, mut alert)) => {
                        let mut out = Vec::new();
                        let _ = alert.write_all(&mut out);
                        let _ = tcp.send_all(uniproxy_buf::Buf::from_vec(out)).await;
                        return Err(io::Error::new(io::ErrorKind::InvalidData, e));
                    }
                }
            };
            let cfg = choose(accepted.client_hello().server_name());
            let conn = match accepted.into_connection(cfg) {
                Ok(c) => c,
                Err((e, mut alert)) => {
                    let mut out = Vec::new();
                    let _ = alert.write_all(&mut out);
                    let _ = tcp.send_all(uniproxy_buf::Buf::from_vec(out)).await;
                    return Err(io::Error::new(io::ErrorKind::InvalidData, e));
                }
            };
            let eng = Engine::new(tcp, rustls::Connection::from(conn));
            eng.handshake().await?;
            Ok(eng)
        };
        let eng = with_handshake_timeout(handshake_timeout, fut).await?;
        Ok(TlsStream { eng })
    }

    /// The client's certificate (leaf, DER), when it sent one and it was verified.
    pub fn peer_cert_der(&self) -> Option<&rustls::pki_types::CertificateDer<'static>> {
        self.eng.info().peer_cert.as_ref()
    }

    /// The protocol, cipher suite and resumption of the handshake that just completed.
    pub fn negotiated(&self) -> Option<crate::Negotiated> {
        self.eng.info().negotiated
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
