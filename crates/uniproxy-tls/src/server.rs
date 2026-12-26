//! Server side: TLS termination for accepted TCP connections.

use std::cell::{Cell, RefCell};
use std::io;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use rustls::ServerConfig;
use rustls::server::ServerConnection;
use uniproxy_buf::Buf;
use uniproxy_rt::TcpStream;

use crate::cert::CertStore;
use crate::crl_info::Terms;
use crate::early::{self, EarlyData};
use crate::engine::{Engine, with_handshake_timeout};
use crate::error::Error;
use crate::faults::Ignored;
use crate::forgiving::Forgiving;
use crate::keylog::SessionKeys;
use crate::params::{CipherOrder, TlsParams};
use crate::presented::Presented;
use crate::session_cache::SessionCache;
use crate::sigalgs::{Certs, LimitedClients, Presenter};
use crate::tickets::{OfFile, Random, Rules};
use crate::way::{Checks, ClientChain};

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
    resolver: Arc<dyn Certs>,
    alpn: &[&[u8]],
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Result<Arc<ServerConfig>, Error> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let protocols = crate::alpn_challenge::with_protocol(alpn);
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(Presenter::new(resolver, &[], &protocols)));
    cfg.alpn_protocols = protocols;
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
    resolver: Arc<dyn Certs>,
    alpn: &[&[u8]],
    ca_pem: &[u8],
    required: bool,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Result<Arc<ServerConfig>, Error> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let auth = ClientAuthPem { ca_pem, required, crl_pem: None, verify_pem: None, ignored: Ignored::default() };
    let (verifier, checks) = client_verifier(provider.clone(), &auth, true)?;
    let protocols = crate::alpn_challenge::with_protocol(alpn);
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)?
        .with_client_cert_verifier(verifier)
        .with_cert_resolver(Arc::new(Presenter::new(resolver, &[], &protocols).checking(Some(checks))));
    cfg.alpn_protocols = protocols;
    let lifetime = Duration::from_secs(24 * 3600);
    cfg.ticketer = Arc::new(Random::new(Rules::of(Some(&auth), &[]), lifetime)?);
    cfg.session_storage = Arc::new(SessionCache::new(20_000, lifetime));
    Ok(Arc::new(cfg))
}

/// No ticket may live longer (RFC 8446, 4.6.1).
const WEEK: Duration = Duration::from_secs(7 * 24 * 3600);

/// What rustls counts to the size of a record as well.
const RECORD_HEADER: usize = 5;

/// Most bytes of a ClientHello that are kept: four full records. A hello that is larger is kept up to
/// this size, and then it is not parsed (see [`exact_hello`]).
const MAX_HELLO: usize = 4 * (5 + (1 << 14));

/// Appends what was read to the ClientHello bytes, up to [`MAX_HELLO`].
fn keep_hello_bytes(hello: &mut Vec<u8>, read: &[u8]) {
    let room = MAX_HELLO.saturating_sub(hello.len());
    hello.extend_from_slice(&read[..read.len().min(room)]);
}

/// The records that carry the ClientHello, as the client sent them: a handshake message may span
/// several records (RFC 8446, 5.1), and the message ends where its header says. Nothing after it is
/// kept, the client's next flight included.
fn exact_hello(mut hello: Vec<u8>) -> Vec<u8> {
    const HANDSHAKE: u8 = 22;
    let mut msg = Vec::new();
    let mut at = 0;
    while let Some(head) = hello.get(at..at + 5).filter(|h| h[0] == HANDSHAKE) {
        let start = at + 5;
        let end = (start + usize::from(u16::from_be_bytes([head[3], head[4]]))).min(hello.len());
        msg.extend_from_slice(&hello[start..end]);
        at = end;
        if msg.len() >= 4 && msg.len() >= 4 + u32::from_be_bytes([0, msg[1], msg[2], msg[3]]) as usize {
            break;
        }
    }
    hello.truncate(at);
    hello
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
    /// CAs that complete a chain but are not named to the client (HAProxy `ca-verify-file`): the
    /// request names only the CAs of `ca_pem`. `None`: none.
    pub verify_pem: Option<&'a [u8]>,
    /// Errors of certificates that keep nobody out (`crt-ignore-err`, `ca-ignore-err`): the connection has them noted
    /// ([`crate::Negotiated::faults`]). The client has to hold the key of its certificate all the same.
    pub ignored: Ignored,
}

/// The full server configuration: versions, suites, curves and tickets from `params`, ALPN, and
/// optionally client certificates with revocation. Errors on any bad setting, before a socket is
/// opened.
pub fn server_config_params(
    resolver: Arc<dyn Certs>,
    alpn: &[&[u8]],
    params: &TlsParams,
    client: Option<ClientAuthPem<'_>>,
) -> Result<Arc<ServerConfig>, Error> {
    assemble(resolver, alpn, params, client, true)
}

/// The configuration of a listener whose client certificates are checked against `client`. With
/// `ca_names` the request names the CAs of the file, as HAProxy does.
pub fn server_config_client(
    resolver: Arc<dyn Certs>,
    alpn: &[&[u8]],
    params: &TlsParams,
    client: ClientAuthPem<'_>,
    ca_names: bool,
) -> Result<Arc<ServerConfig>, Error> {
    assemble(resolver, alpn, params, Some(client), ca_names)
}

fn assemble(
    resolver: Arc<dyn Certs>,
    alpn: &[&[u8]],
    params: &TlsParams,
    client: Option<ClientAuthPem<'_>>,
    ca_names: bool,
) -> Result<Arc<ServerConfig>, Error> {
    let versions = params.versions()?;
    let provider = Arc::new(params.provider()?);
    let (verifier, checks) = client.map(|c| client_verifier(provider.clone(), &c, ca_names)).transpose()?.unzip();
    let protocols = crate::alpn_challenge::with_protocol(alpn);
    let resolver = Arc::new(Presenter::new(resolver, &params.sigalgs, &protocols).checking(checks));
    let verifier = match verifier {
        Some(v) if !params.client_sigalgs.is_empty() => Some(Arc::new(LimitedClients::new(v, &params.client_sigalgs)) as _),
        v => v,
    };
    let builder = ServerConfig::builder_with_provider(provider).with_protocol_versions(&versions)?;
    let mut cfg = match verifier {
        None => builder.with_no_client_auth().with_cert_resolver(resolver),
        Some(verifier) => builder.with_client_cert_verifier(verifier).with_cert_resolver(resolver),
    };
    cfg.alpn_protocols = protocols;
    crate::cert_compression::set(&mut cfg, params.cert_compression);
    if let Some(log) = crate::keylog::of_config() {
        cfg.key_log = log;
    }
    cfg.max_fragment_size = params.max_record.map(|n| usize::from(n) + RECORD_HEADER);
    cfg.ignore_client_order = params.cipher_order == CipherOrder::Server;
    if params.early_data && client.is_none() {
        // (rustls takes it only with sessions that it finds here, for each of them can be used once. A client that has
        // to show a certificate is waited for.)
        (cfg.max_early_data_size, cfg.send_half_rtt_data) = (early::MOST, true);
    }
    let (rules, lifetime) = (Rules::of(client.as_ref(), &params.client_sigalgs).at(params.tickets_at.as_deref()), params.session_lifetime.min(WEEK));
    if params.tickets && cfg.max_early_data_size == 0 {
        cfg.ticketer = match params.ticket_keys.clone() {
            Some(keys) => Arc::new(OfFile { keys, rules, lifetime }),
            None => Arc::new(Random::new(rules, lifetime)?),
        };
    }
    cfg.session_storage = match params.session_cache {
        0 => Arc::new(rustls::server::NoServerSessionStorage {}),
        most => Arc::new(SessionCache::new(most, lifetime)),
    };
    Ok(Arc::new(cfg))
}

/// The verifier for client certificates: the CAs in `c.ca_pem`, plus its revocation lists. Without
/// `ca_names` the request names no CA, and the client sends any certificate it has.
pub(crate) fn client_verifier(
    provider: Arc<rustls::crypto::CryptoProvider>,
    c: &ClientAuthPem<'_>,
    ca_names: bool,
) -> Result<(Arc<dyn rustls::server::danger::ClientCertVerifier>, Arc<Checks>), Error> {
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    let mut roots = rustls::RootCertStore::empty();
    let mut cas: Vec<CertificateDer<'static>> = Vec::new();
    for der in CertificateDer::pem_slice_iter(c.ca_pem) {
        let der = der.map_err(|e| Error::Pem(e.to_string()))?;
        roots.add(der.clone())?;
        cas.push(der);
    }
    if cas.is_empty() {
        return Err(Error::Roots("no CA certificate in the client CA file".into()));
    }
    // The names of the request are those of `ca_pem` alone; `verify_pem` only adds trust anchors.
    let named = roots.subjects();
    if let Some(verify) = c.verify_pem {
        for der in CertificateDer::pem_slice_iter(verify) {
            let der = der.map_err(|e| Error::Pem(e.to_string()))?;
            roots.add(der.clone())?;
            cas.push(der);
        }
    }
    let (roots, algorithms) = (Arc::new(roots), provider.signature_verification_algorithms);
    let mut builder = rustls::server::WebPkiClientVerifier::builder_with_provider(roots.clone(), provider);
    if c.verify_pem.is_some() && ca_names {
        builder = builder.clear_root_hint_subjects().add_root_hint_subjects(named);
    }
    let lists = c.crl_pem.map(crate::params::crls_from_pem).transpose()?;
    let terms = lists.as_deref().map(Terms::of).unwrap_or_default();
    let forgiving = match c.ignored.is_none() {
        true => None,
        false => Some(Forgiving::new(c.ignored, cas.clone(), roots.clone(), lists.as_deref(), algorithms)?),
    };
    if let Some(lists) = lists {
        // Expired lists are refused: rustls-webpki ignores nextUpdate unless asked.
        builder = builder.with_crls(lists).enforce_revocation_expiration();
    }
    if !c.required {
        builder = builder.allow_unauthenticated();
    }
    if !ca_names {
        builder = builder.clear_root_hint_subjects();
    }
    let verifier = builder.build().map_err(|e| Error::Roots(e.to_string()))?;
    // (What the rules are told of the way comes from the strict one, which lets nothing pass.)
    let checks = Checks { cas, roots, algorithms: algorithms.all, verifier: verifier.clone(), has_lists: c.crl_pem.is_some() };
    Ok((Arc::new(crate::sigalgs::NotingClients::new(verifier, terms, forgiving)), Arc::new(checks)))
}

/// A server-side TLS connection on top of an accepted [`TcpStream`].
///
/// `recv` and `send_all` take `&self` and may run concurrently from two futures on the same
/// thread; see the crate docs for the design. Dropping the stream closes the TCP socket without
/// close_notify; call [`TlsStream::shutdown_write`] first for a clean end.
pub struct TlsStream {
    /// Behind a pointer: it is large, and the stream goes from hand to hand.
    eng: Rc<Engine>,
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
        let eng = Rc::new(Engine::new(tcp, rustls::Connection::from(conn)));
        with_handshake_timeout(handshake_timeout, Box::pin(eng.handshake())).await?;
        refuse_validation(&eng)?;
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
            let greeted = Greeted::read(&tcp, early).await?;
            let cfg = choose(greeted.accepted.client_hello().server_name());
            greeted.go_on(tcp, cfg).await
        });
        let eng = with_handshake_timeout(handshake_timeout, fut).await?;
        refuse_validation(&eng)?;
        Ok(TlsStream { eng })
    }

    /// Like [`TlsStream::accept_with`], for a listener that gets certificates while its clients wait: `ready` hears the
    /// name that the client asks for, and the handshake goes on when it is done. That time is not counted against
    /// `handshake_timeout`, so `ready` has to have a limit of its own. A CA that validates (`acme-tls/1`) never waits:
    /// it is what the others wait for.
    pub async fn accept_after(
        tcp: TcpStream,
        early: Option<Buf>,
        ready: impl AsyncFnOnce(&str),
        choose: impl FnOnce(Option<&str>) -> Arc<ServerConfig>,
        handshake_timeout: Duration,
    ) -> io::Result<TlsStream> {
        let fut = Box::pin(async {
            let greeted = with_handshake_timeout(handshake_timeout, Greeted::read(&tcp, early)).await?;
            let hello = greeted.accepted.client_hello();
            let name = hello.server_name().filter(|_| !crate::alpn_challenge::only_acme(&hello)).map(str::to_owned);
            if let Some(name) = name {
                ready(&name).await;
                if tcp.has_left() {
                    return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
                }
            }
            let cfg = choose(greeted.accepted.client_hello().server_name());
            with_handshake_timeout(handshake_timeout, greeted.go_on(tcp, cfg)).await
        });
        let eng = fut.await?;
        refuse_validation(&eng)?;
        Ok(TlsStream { eng })
    }

    /// The client's certificate (leaf, DER), when it sent one and it was verified.
    pub fn peer_cert_der(&self) -> Option<&rustls::pki_types::CertificateDer<'static>> {
        self.eng.info().peer_cert.as_ref()
    }

    /// The certificates of the client, when it sent some and the rules read chains (see [`crate::Keep`]).
    pub fn client_chain(&self) -> Option<&ClientChain> {
        self.eng.info().client_chain.as_ref()
    }

    /// The ClientHello as the client sent it, when the rules read it (see [`crate::Keep`]).
    pub fn client_hello(&self) -> Option<&[u8]> {
        self.eng.info().hello.as_deref()
    }

    /// The certificate that the client was shown.
    pub fn presented(&self) -> Option<&Presented> {
        self.eng.info().presented.as_ref()
    }

    /// The keys of the session, when they are kept ([`crate::keep_keys`]).
    pub fn session_keys(&self) -> Option<&SessionKeys> {
        self.eng.info().keys.as_deref()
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

    /// [`TcpStream::recv_first`]: no buffer is held while nothing comes.
    pub async fn recv_first(&self, buf: fn() -> Buf) -> (io::Result<usize>, Buf) {
        self.eng.recv_first(buf).await
    }

    /// See `AsyncStream::may_post`.
    pub fn may_post(&self, n: usize) -> bool {
        self.eng.may_post(n)
    }

    /// See `AsyncStream::post`.
    pub fn post(&self, buf: Buf) -> Result<(), Buf> {
        self.eng.post(buf)
    }

    /// Encrypts and sends all of `buf`. On return `buf` is advanced past what was sent.
    pub async fn send_all(&self, buf: Buf) -> (io::Result<()>, Buf) {
        self.eng.send_all(buf).await
    }

    /// Sends close_notify and half-closes TCP. Receiving keeps working.
    pub async fn shutdown_write(&self) -> io::Result<()> {
        self.eng.shutdown_write().await
    }

    /// The client has sent early data, and may be heard before its handshake is over. `None`: it has sent none, and the
    /// handshake is over.
    pub fn early_data(&self) -> Option<EarlyData> {
        self.eng.pending().map(|_| EarlyData(self.eng.clone()))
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

/// A client that has said what it wants, and has no answer yet.
struct Greeted {
    accepted: rustls::server::Accepted,
    /// The ClientHello as it came, when a rule reads it (see `keep`).
    hello: Option<Vec<u8>>,
}

impl Greeted {
    /// Reads the ClientHello. `early`: what has been read from the client already.
    async fn read(tcp: &TcpStream, early: Option<Buf>) -> io::Result<Greeted> {
        let mut acceptor = rustls::server::Acceptor::default();
        let mut buf = early.unwrap_or_else(|| uniproxy_rt::buf_pool().get());
        // The bytes of the ClientHello, copied only when a rule reads them (see `keep`).
        let keep_hello = crate::keep::kept().client_hello;
        let mut hello = Vec::new();
        let accepted = loop {
            if buf.is_empty() {
                let (r, b) = tcp.recv(buf).await;
                buf = b;
                if r? == 0 {
                    return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
                }
            }
            if keep_hello {
                keep_hello_bytes(&mut hello, buf.as_slice());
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
        Ok(Greeted { accepted, hello: keep_hello.then(|| exact_hello(hello)) })
    }

    /// The rest of the handshake, with `cfg`.
    async fn go_on(self, tcp: TcpStream, cfg: Arc<ServerConfig>) -> io::Result<Rc<Engine>> {
        let (shown, keys) = (Cell::new(None), RefCell::new(None));
        let (conn, cert) = crate::tickets::with_shown(&shown, || {
            Presented::by(|| crate::keylog::catching(&keys, || self.accepted.into_connection(cfg)))
        });
        let conn = match conn {
            Ok(c) => c,
            Err((e, mut alert)) => {
                let mut out = Vec::new();
                let _ = alert.write_all(&mut out);
                let _ = tcp.send_all(uniproxy_buf::Buf::from_vec(out)).await;
                return Err(io::Error::new(io::ErrorKind::InvalidData, e));
            }
        };
        let eng = Rc::new(
            Engine::new(tcp, rustls::Connection::from(conn))
                .presenting(cert)
                .with_shown(shown.get())
                .with_keys(keys.take())
                .with_hello(self.hello),
        );
        eng.handshake().await?;
        Ok(eng)
    }
}

/// A connection that negotiated `acme-tls/1` is a CA's validation, never a client's: it is closed
/// without a request.
fn refuse_validation(eng: &Engine) -> io::Result<()> {
    if eng.info().alpn.as_deref() == Some(crate::alpn_challenge::PROTOCOL) {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "TLS-ALPN-01 validation connection"));
    }
    Ok(())
}
