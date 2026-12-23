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
use crate::params::{CipherOrder, TlsParams};
use crate::presented::Presented;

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
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = client_verifier(provider.clone(), &ClientAuthPem { ca_pem, required, crl_pem: None })?;
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)?
        .with_client_cert_verifier(verifier)
        .with_cert_resolver(resolver);
    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    cfg.ticketer = rustls::crypto::ring::Ticketer::new()?;
    Ok(Arc::new(cfg))
}

/// Client certificate checking for one site.
#[derive(Debug, Clone, Copy)]
pub struct ClientAuthPem<'a> {
    /// PEM with the CAs that sign client certificates.
    pub ca_pem: &'a [u8],
    /// Without a valid certificate the handshake fails (`verify: required`).
    pub required: bool,
    /// PEM with the revocation lists of those CAs. A revoked certificate is refused; a list that
    /// has expired refuses every certificate that needs it (as OpenSSL does with CRL checking).
    /// A certificate whose CA has no list is refused too (`crl-file` in HAProxy works the same).
    pub crl_pem: Option<&'a [u8]>,
}

/// The full server configuration: versions, suites, curves and tickets from `params`, ALPN, and
/// optionally client certificates with revocation. Errors on any bad setting, before a socket is
/// opened.
pub fn server_config_params(
    resolver: Arc<dyn rustls::server::ResolvesServerCert>,
    alpn: &[&[u8]],
    params: &TlsParams,
    client: Option<ClientAuthPem<'_>>,
) -> Result<Arc<ServerConfig>, Error> {
    let provider = Arc::new(params.provider()?);
    let versions = params.versions()?;
    let builder = ServerConfig::builder_with_provider(provider.clone()).with_protocol_versions(&versions)?;
    let mut cfg = match client {
        None => builder.with_no_client_auth().with_cert_resolver(resolver),
        Some(c) => {
            let verifier = client_verifier(provider, &c)?;
            builder.with_client_cert_verifier(verifier).with_cert_resolver(resolver)
        }
    };
    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    cfg.ignore_client_order = params.cipher_order == CipherOrder::Server;
    // Without tickets rustls keeps no ticket key; resumption then goes through the session ID cache.
    if params.tickets {
        cfg.ticketer = rustls::crypto::ring::Ticketer::new()?;
    }
    Ok(Arc::new(cfg))
}

/// The verifier for client certificates: the CAs in `c.ca_pem`, plus its revocation lists.
fn client_verifier(
    provider: Arc<rustls::crypto::CryptoProvider>,
    c: &ClientAuthPem<'_>,
) -> Result<Arc<dyn rustls::server::danger::ClientCertVerifier>, Error> {
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    let mut roots = rustls::RootCertStore::empty();
    let mut n = 0;
    for der in CertificateDer::pem_slice_iter(c.ca_pem) {
        roots.add(der.map_err(|e| Error::Pem(e.to_string()))?)?;
        n += 1;
    }
    if n == 0 {
        return Err(Error::Roots("no CA certificate in the client CA file".into()));
    }
    let mut builder = rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider);
    if let Some(pem) = c.crl_pem {
        // Expired lists are refused: rustls-webpki ignores nextUpdate unless asked.
        builder = builder.with_crls(crate::params::crls_from_pem(pem)?).enforce_revocation_expiration();
    }
    if !c.required {
        builder = builder.allow_unauthenticated();
    }
    builder.build().map_err(|e| Error::Roots(e.to_string()))
}

/// A server-side TLS connection on top of an accepted [`TcpStream`].
///
/// `recv` and `send_all` take `&self` and may run concurrently from two futures on the same
/// thread; see the crate docs for the design. Dropping the stream closes the TCP socket without
/// close_notify; call [`TlsStream::shutdown_write`] first for a clean end.
pub struct TlsStream {
    /// Boxed: it is large, and the stream goes from hand to hand.
    eng: Box<Engine>,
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
        let eng = Box::new(Engine::new(tcp, rustls::Connection::from(conn)));
        with_handshake_timeout(handshake_timeout, Box::pin(eng.handshake())).await?;
        Ok(TlsStream { eng })
    }

    /// Like [`TlsStream::accept`], but the configuration is chosen after the ClientHello, from
    /// its SNI (`None` without one): per-site client authentication, ALPN or protocols. `early`
    /// is what has been read from the client already.
    pub async fn accept_with(
        tcp: TcpStream,
        early: Option<Buf>,
        choose: impl FnOnce(Option<&str>) -> Arc<ServerConfig>,
        handshake_timeout: Duration,
    ) -> io::Result<TlsStream> {
        // Boxed: every connection would carry the state of it to its end.
        let fut = Box::pin(async {
            let mut acceptor = rustls::server::Acceptor::default();
            let mut buf = early.unwrap_or_else(|| uniproxy_rt::buf_pool().get());
            let accepted = loop {
                if buf.is_empty() {
                    let (r, b) = tcp.recv(buf).await;
                    buf = b;
                    if r? == 0 {
                        return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
                    }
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
            // Who has gone by now will not finish the handshake: under load many clients give up
            // while they wait, and the signatures for them are most of the work.
            if tcp.has_left() {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
            let cfg = choose(accepted.client_hello().server_name());
            let (conn, cert) = Presented::by(|| accepted.into_connection(cfg));
            let conn = match conn {
                Ok(c) => c,
                Err((e, mut alert)) => {
                    let mut out = Vec::new();
                    let _ = alert.write_all(&mut out);
                    let _ = tcp.send_all(uniproxy_buf::Buf::from_vec(out)).await;
                    return Err(io::Error::new(io::ErrorKind::InvalidData, e));
                }
            };
            let eng = Box::new(Engine::new(tcp, rustls::Connection::from(conn)).presenting(cert));
            eng.handshake().await?;
            Ok(eng)
        });
        let eng = with_handshake_timeout(handshake_timeout, fut).await?;
        Ok(TlsStream { eng })
    }

    /// The client's certificate (leaf, DER), when it sent one and it was verified.
    pub fn peer_cert_der(&self) -> Option<&rustls::pki_types::CertificateDer<'static>> {
        self.eng.info().peer_cert.as_ref()
    }

    /// The certificate that the client was shown.
    pub fn presented(&self) -> Option<&Presented> {
        self.eng.info().presented.as_ref()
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

    /// The TCP connection underneath.
    pub fn tcp(&self) -> &TcpStream {
        self.eng.tcp()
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
