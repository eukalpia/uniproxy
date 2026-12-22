//! Client side: TLS to backends.

use std::io;
use std::sync::Arc;

use rustls::client::ClientConnection;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime, pem::PemObject};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use uniproxy_buf::Buf;
use uniproxy_rt::TcpStream;

use crate::engine::Engine;
use crate::error::Error;

/// Which certificates a backend connection trusts.
#[derive(Debug, Clone)]
pub enum RootsChoice {
    /// Mozilla's root store, compiled in via `webpki-roots`.
    WebPki,
    /// Exactly the CA certificates in this PEM bundle (for private PKI).
    CustomCaPem(Vec<u8>),
    /// Accepts any certificate for any name. The handshake signature is still checked, so the
    /// peer must hold the key of the certificate it presents, but nothing says who that is:
    /// any man in the middle passes. Only for explicitly configured test backends.
    DangerousInsecureSkipVerifyForTestBackends,
}

/// Builds a client configuration: TLS 1.2 and 1.3 only, the `ring` provider, the given ALPN
/// offer, and the chosen trust roots.
pub fn client_config(roots: RootsChoice, alpn: &[&[u8]]) -> Result<Arc<ClientConfig>, Error> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS12, &rustls::version::TLS13])?;
    let mut cfg = match roots {
        RootsChoice::WebPki => {
            let store = RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            };
            builder.with_root_certificates(store).with_no_client_auth()
        }
        RootsChoice::CustomCaPem(pem) => {
            let mut store = RootCertStore::empty();
            let mut n = 0usize;
            for der in CertificateDer::pem_slice_iter(&pem) {
                let der = der.map_err(|e| Error::Pem(e.to_string()))?;
                store.add(der)?;
                n += 1;
            }
            if n == 0 {
                return Err(Error::Roots("no CA certificate in PEM input".into()));
            }
            builder.with_root_certificates(store).with_no_client_auth()
        }
        RootsChoice::DangerousInsecureSkipVerifyForTestBackends => builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(SkipServerVerification::new(provider)))
            .with_no_client_auth(),
    };
    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Ok(Arc::new(cfg))
}

/// A client-side TLS connection on top of a connected [`TcpStream`].
///
/// Same concurrency contract as the server stream: `recv` and `send_all` may run concurrently
/// from two futures on one thread.
pub struct TlsClientStream {
    eng: Engine,
}

impl TlsClientStream {
    /// Performs the client handshake for `server_name` (checked against the certificate unless
    /// the config skips verification). The handshake has no timeout of its own: wrap the call in
    /// `uniproxy_rt::timeout` if you need one.
    pub async fn connect(
        tcp: TcpStream,
        server_name: ServerName<'static>,
        cfg: Arc<ClientConfig>,
    ) -> io::Result<TlsClientStream> {
        let conn = ClientConnection::new(cfg, server_name)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let eng = Engine::new(tcp, rustls::Connection::from(conn));
        eng.handshake().await.map_err(crate::reason::explained)?;
        Ok(TlsClientStream { eng })
    }

    /// See [`crate::TlsStream::recv`].
    pub async fn recv(&self, buf: Buf) -> (io::Result<usize>, Buf) {
        self.eng.recv(buf).await
    }

    /// See [`crate::TlsStream::send_all`].
    pub async fn send_all(&self, buf: Buf) -> (io::Result<()>, Buf) {
        self.eng.send_all(buf).await
    }

    /// See [`crate::TlsStream::shutdown_write`].
    pub async fn shutdown_write(&self) -> io::Result<()> {
        self.eng.shutdown_write().await
    }

    /// The ALPN protocol the server selected, if any.
    pub fn alpn(&self) -> Option<&[u8]> {
        self.eng.info().alpn.as_deref()
    }

    /// The end-entity certificate the server presented (DER).
    pub fn peer_cert_der(&self) -> Option<&CertificateDer<'static>> {
        self.eng.info().peer_cert.as_ref()
    }

    /// The underlying TCP socket (for peer address and similar).
    pub fn tcp(&self) -> &TcpStream {
        self.eng.tcp()
    }

    /// The protocol, cipher suite and resumption of the handshake (see [`crate::TlsStream::negotiated`]).
    pub fn negotiated(&self) -> Option<crate::Negotiated> {
        self.eng.info().negotiated
    }
}

/// Verifier for `DangerousInsecureSkipVerifyForTestBackends`: trusts every chain and name, but
/// still verifies the handshake signatures with the provider's algorithms.
#[derive(Debug)]
struct SkipServerVerification {
    algs: WebPkiSupportedAlgorithms,
}

impl SkipServerVerification {
    fn new(provider: Arc<CryptoProvider>) -> Self {
        SkipServerVerification {
            algs: provider.signature_verification_algorithms,
        }
    }
}

impl ServerCertVerifier for SkipServerVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}
