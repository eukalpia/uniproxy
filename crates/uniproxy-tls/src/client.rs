//! Client side: TLS to backends.

use std::cell::{Cell, RefCell};
use std::io::{self, Write};
use std::sync::Arc;

use rustls::client::{ClientConnection, Resumption, WebPkiServerVerifier};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use uniproxy_buf::Buf;
use uniproxy_rt::TcpStream;

use crate::client_sessions::{NotingServer, Sessions};
use crate::crl_info::Terms;
use crate::engine::Engine;
use crate::error::Error;
use crate::params::TlsParams;
use crate::sigalgs::{check_keys, limit_key, limit_server};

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
    client_config_with(ClientOptions {
        roots,
        alpn: alpn.iter().map(|p| p.to_vec()).collect(),
        ..ClientOptions::default()
    })
}

/// Everything a backend connection can be configured with (`backend_tls`).
#[derive(Clone)]
pub struct ClientOptions {
    /// Which certificates are trusted.
    pub roots: RootsChoice,
    /// ALPN protocols offered, in order.
    pub alpn: Vec<Vec<u8>>,
    /// Versions, cipher suites, curves.
    pub params: TlsParams,
    /// Client certificate and key we present to the server, both PEM (`cert` and `key`).
    pub identity: Option<(Vec<u8>, Vec<u8>)>,
    /// PEM with the revocation lists that apply to the server's certificate chain (`crl`).
    pub crl_pem: Option<Vec<u8>>,
    /// The name the server certificate must carry, instead of the SNI (`verify_host`).
    pub verify_host: Option<ServerName<'static>>,
    /// Resume sessions with the server (TLS 1.2 session IDs and tickets, TLS 1.3 tickets). `false`
    /// makes every connection a full handshake (`no-ssl-reuse`).
    pub session_reuse: bool,
    /// What is said first may go with the first message, if the session with the server allows it (`allow-0rtt`):
    /// see [`TlsClientStream::connect_saying`].
    pub early_data: bool,
}

// Not derived: `identity` holds a private key, which must not reach a log through `Debug`.
impl std::fmt::Debug for ClientOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientOptions")
            .field("roots", &self.roots)
            .field("alpn", &self.alpn)
            .field("params", &self.params)
            .field("identity", &self.identity.as_ref().map(|_| "<redacted>"))
            .field("crl_pem", &self.crl_pem.as_ref().map(|c| c.len()))
            .field("verify_host", &self.verify_host)
            .field("session_reuse", &self.session_reuse)
            .field("early_data", &self.early_data)
            .finish()
    }
}

impl Default for ClientOptions {
    fn default() -> Self {
        ClientOptions {
            roots: RootsChoice::WebPki,
            alpn: Vec::new(),
            params: TlsParams::default(),
            identity: None,
            crl_pem: None,
            verify_host: None,
            session_reuse: true,
            early_data: false,
        }
    }
}

/// Builds a client configuration from [`ClientOptions`]. A session is resumed only as long as a full
/// handshake would take the certificate that it began with.
pub fn client_config_with(o: ClientOptions) -> Result<Arc<ClientConfig>, Error> {
    let provider = Arc::new(o.params.provider()?);
    let versions = o.params.versions()?;
    let builder = ClientConfig::builder_with_provider(provider.clone()).with_protocol_versions(&versions)?;
    let sigalgs = &o.params.sigalgs;
    let custom = o.crl_pem.is_some() || o.verify_host.is_some() || !sigalgs.is_empty();
    let unchecked = matches!(o.roots, RootsChoice::DangerousInsecureSkipVerifyForTestBackends);
    let mut lists = Terms::default();
    let builder = match o.roots {
        RootsChoice::DangerousInsecureSkipVerifyForTestBackends => {
            if custom {
                return Err(Error::Roots("verify: false cannot be combined with crl, verify_host or sigalgs".into()));
            }
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(SkipServerVerification::new(provider.clone())))
        }
        roots => {
            let store = Arc::new(roots_store(roots)?);
            let mut verifier = WebPkiServerVerifier::builder_with_provider(store, provider.clone());
            if let Some(pem) = &o.crl_pem {
                let crls = crate::params::crls_from_pem(pem)?;
                lists = Terms::of(&crls);
                verifier = verifier.with_crls(crls).enforce_revocation_expiration();
            }
            let inner = verifier.build().map_err(|e| Error::Roots(e.to_string()))?;
            let base: Arc<dyn ServerCertVerifier> = match o.verify_host {
                None => inner,
                Some(name) => Arc::new(VerifyAs { inner, name }),
            };
            let noting = NotingServer { inner: limit_server(base, sigalgs), lists };
            builder.dangerous().with_custom_certificate_verifier(Arc::new(noting))
        }
    };
    let mut cfg = match &o.identity {
        None => builder.with_no_client_auth(),
        Some((cert, key)) => {
            let (chain, key) = identity_from_pem(cert, key)?;
            let schemes = &o.params.client_sigalgs;
            let mut own = CertifiedKey::from_der(chain, key, &provider)?;
            check_keys([&own], schemes)?;
            own.key = limit_key(own.key, schemes);
            builder.with_client_cert_resolver(Arc::new(SingleCertAndKey::from(own)))
        }
    };
    cfg.alpn_protocols = o.alpn;
    cfg.resumption = match o.session_reuse {
        false => Resumption::disabled(),
        // No certificate was checked, so there is none that could end.
        true if unchecked => Resumption::default(),
        true => Resumption::store(Arc::new(Sessions::default())),
    };
    cfg.enable_early_data = o.early_data;
    if let Some(log) = crate::keylog::of_config() {
        cfg.key_log = log;
    }
    Ok(Arc::new(cfg))
}

/// The trust store for `roots`. Not used for the insecure test choice.
fn roots_store(roots: RootsChoice) -> Result<RootCertStore, Error> {
    match roots {
        RootsChoice::WebPki => Ok(RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() }),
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
            Ok(store)
        }
        RootsChoice::DangerousInsecureSkipVerifyForTestBackends => {
            Err(Error::Roots("no trust store for the insecure test choice".into()))
        }
    }
}

/// The client certificate chain and key from PEM (`cert` may hold intermediates after the leaf).
fn identity_from_pem(
    cert: &[u8],
    key: &[u8],
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), Error> {
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert)
        .collect::<Result<_, _>>()
        .map_err(|e| Error::Pem(e.to_string()))?;
    if chain.is_empty() {
        return Err(Error::MissingCertificate);
    }
    let key = PrivateKeyDer::from_pem_slice(key).map_err(|e| match e {
        rustls::pki_types::pem::Error::NoItemsFound => Error::MissingKey,
        other => Error::Pem(other.to_string()),
    })?;
    Ok((chain, key))
}

/// Checks the certificate against `inner` as if the server were named `name`. The SNI is
/// untouched: it is what the server selects its certificate by.
#[derive(Debug)]
struct VerifyAs {
    inner: Arc<WebPkiServerVerifier>,
    name: ServerName<'static>,
}

impl ServerCertVerifier for VerifyAs {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _sni: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.inner.verify_server_cert(end_entity, intermediates, &self.name, ocsp, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// A client-side TLS connection on top of a connected [`TcpStream`].
///
/// Same concurrency contract as the server stream: `recv` and `send_all` may run concurrently
/// from two futures on one thread.
pub struct TlsClientStream {
    /// Boxed, as in [`crate::TlsStream`].
    eng: Box<Engine>,
    /// See [`TlsClientStream::take_said`].
    said: Cell<bool>,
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
        TlsClientStream::connect_saying(tcp, server_name, cfg, &[]).await
    }

    /// The same, and `first` goes with the first message if the server has given a session that allows it
    /// ([`ClientOptions::early_data`]). [`TlsClientStream::take_said`] tells whether the server has taken it. Whoever has
    /// recorded it can send it to the server again: it must be something that may come twice.
    pub async fn connect_saying(
        tcp: TcpStream,
        server_name: ServerName<'static>,
        mut cfg: Arc<ClientConfig>,
        first: &[u8],
    ) -> io::Result<TlsClientStream> {
        if first.is_empty() && cfg.enable_early_data {
            // (The server would be told that something comes, and take what follows for that.)
            Arc::make_mut(&mut cfg).enable_early_data = false;
        }
        let sent = crate::keep::kept().server_name.then(|| match &server_name {
            ServerName::DnsName(name) => name.as_ref().to_owned(),
            _ => String::new(),
        });
        let (shown, keys) = (Cell::new(None), RefCell::new(None));
        let mut conn = crate::tickets::with_shown(&shown, || crate::keylog::catching(&keys, || ClientConnection::new(cfg, server_name)))
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        // All of it or nothing: the server must not wait for the rest of it.
        let says = !first.is_empty()
            && conn.early_data().is_some_and(|mut early| early.bytes_left() >= first.len() && early.write_all(first).is_ok());
        let eng = Engine::new(tcp, rustls::Connection::from(conn)).with_shown(shown.get()).with_keys(keys.take());
        let eng = Box::new(eng.sending_sni(sent.filter(|n| !n.is_empty())));
        eng.handshake().await.map_err(crate::reason::explained)?;
        let said = Cell::new(says && eng.took_early_data());
        Ok(TlsClientStream { eng, said })
    }

    /// Whether the server has got already what [`TlsClientStream::connect_saying`] was to say. Once.
    pub fn take_said(&self) -> bool {
        self.said.take()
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
    /// Whether the peer has sent something that nobody has read, as far as it is here already.
    pub fn holds_unread(&self) -> bool {
        self.eng.holds_unread()
    }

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

    /// The certificate chain the server presented, DER, leaf first, when the rules read chains.
    pub fn peer_chain_der(&self) -> Option<&[u8]> {
        self.eng.info().chain.as_deref()
    }

    /// The SNI name sent to the server, when the rules read it (`ssl_bc_sni`).
    pub fn sent_sni(&self) -> Option<&str> {
        self.eng.info().sni.as_deref()
    }

    /// See [`crate::TlsStream::session_keys`].
    pub fn session_keys(&self) -> Option<&crate::SessionKeys> {
        self.eng.info().keys.as_deref()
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

/// A client for probing a TLS-ALPN-01 challenge: it accepts any certificate and checks nothing
/// but that the handshake completes. The probe reads the certificate with
/// `TlsClientStream::peer_cert_der` and checks the acmeIdentifier itself (RFC 8737 section 3).
/// Not for connecting to anything that is trusted: only tests use it.
#[doc(hidden)]
pub fn alpn_probe_config(alpn: &[&[u8]]) -> Result<Arc<ClientConfig>, Error> {
    #[derive(Debug)]
    struct AcceptAny(Vec<SignatureScheme>);
    impl ServerCertVerifier for AcceptAny {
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
        fn verify_tls12_signature(&self, _: &[u8], _: &CertificateDer<'_>, _: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(&self, _: &[u8], _: &CertificateDer<'_>, _: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.0.clone()
        }
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let schemes = provider.signature_verification_algorithms.supported_schemes();
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS12, &rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny(schemes)))
        .with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Ok(Arc::new(cfg))
}
