//! TLS for UniProxy.
//!
//! Server-side termination ([`TlsStream`], [`server_config`], [`CertStore`]) and client-side TLS
//! to backends ([`TlsClientStream`], [`client_config`]) over `uniproxy-rt` sockets, using
//! rustls's sans-IO connections. Nothing here uses tokio: rustls only consumes and produces
//! bytes, and this crate moves them through owned buffers from `uniproxy-buf`.
//!
//! # Choices
//!
//! * **rustls 0.23** with the **`ring`** provider. The default `aws-lc-rs` needs a C toolchain
//!   plus cmake (and nasm on some targets); `ring` needs only a C compiler, which keeps macOS and
//!   `rust:1-bookworm` builds simple. The cost: no X25519MLKEM768 hybrid key exchange yet.
//!   Revisit when that matters.
//! * **TLS 1.2 and 1.3 only.** rustls implements neither TLS 1.0/1.1 nor renegotiation.
//! * **No tokio.** `rustls::ServerConnection`/`ClientConnection` are driven by hand: read
//!   ciphertext from the socket, `read_tls` + `process_new_packets`, read plaintext; write
//!   plaintext, `write_tls`, send ciphertext.
//!
//! # Concurrency
//!
//! See the `engine` module source for the full argument. In short: rustls state is never borrowed
//! across an `.await`; reads and writes issue different socket operations; ciphertext reaches the
//! socket in production order through one lock that `recv` never waits on.

#![forbid(unsafe_code)]
#![deny(clippy::print_stdout, clippy::print_stderr)]

mod alpn_challenge;
mod book;
mod cert;
mod cert_compression;
mod cipher_list;
mod system_ca;
mod client;
mod client_sessions;
mod crl_info;
mod conn;
mod crt_control;
mod crt_line;
mod crt_registry;
mod crt_list;
mod crt_resolver;
mod early;
mod engine;
mod error;
mod faults;
mod forgiving;
mod info;
mod issuers;
mod ocsp;
pub mod on_demand;
mod ocsp_der;
mod ocsp_http;
#[cfg(test)]
mod ocsp_responder;
mod ocsp_update;
#[cfg(test)]
mod ocsp_vectors;
mod live;
mod keep;
mod keylog;
mod lock;
mod params;
mod presented;
mod reason;
mod served;
mod revocation;
mod server;
mod session_cache;
mod sigalgs;
mod tickets;
mod trust;
mod way;

pub use alpn_challenge::{Challenge as AlpnChallenge, PROTOCOL as ACME_TLS_ALPN, open as open_alpn_challenge};
pub use book::{Listing, Status};
pub use cert::{CertStore, ReloadableCerts, pem_has_key};
pub use system_ca::system_ca_pem;
pub use cipher_list::{ListRead, read_ciphers, read_ciphersuites, read_curves};
pub use info::{Details, key_algorithm};
pub use issuers::Issuers;
pub use keep::{Keep, kept, set_keep};
pub use keylog::{Secret, SessionKeys, keep_keys};
pub use live::{ListenerTls, LiveConfig};
pub use presented::Presented;
pub use served::{ListenerCerts, OcspCandidate, ServedCerts, StapleRow, UpdateState, UpdateStatus};
pub use ocsp_update::{OcspPolicy, OcspUpdater};
pub use served::Staple;
pub use revocation::{Checked, Revocations, Standing};
pub use tickets::TicketKeys;
pub use sigalgs::{
    Certs,
    check_keys as check_sigalgs, is_name as is_sigalg, names as sigalg_names, read as read_sigalgs, schemes as sigalg_schemes,
};
pub use trust::ClientSetup;
pub use trust::{CrlDetails, TrustFile, TrustItem, TrustKind, TrustListing};
pub use way::ClientChain;
pub use client::{ClientOptions, RootsChoice, TlsClientStream, alpn_probe_config, client_config, client_config_with};
pub use conn::Conn;
pub use crt_line::{Errors as CrtListErrors, Filter, CertWords, Line as CrtListLine, LineTls, Parsed as CrtListParsed, Verify, parse as parse_crt_list};
pub use crt_list::{Choice, ClientCert, CrtList, ListedCert};
pub use crt_registry::LineInput;
pub use crt_control::{CrtControl, SniRow};
pub use crt_resolver::{CrtResolver, CrtRouter, CrtShared};
pub use early::EarlyData;
pub use engine::Negotiated;
pub use error::Error;
pub use faults::{CertErrors, Faults, Ignored};
pub use rustls::pki_types::ServerName;
pub use rustls::sign::CertifiedKey;
pub use rustls::{ClientConfig, ServerConfig, SignatureScheme};
pub use params::{
    CipherOrder, TlsParams, TlsVersion, crls_from_pem, curve_canonical_name, curve_names, is_cipher_suite, is_curve, suite_iana_name,
    suite_version, suites_of_version, supported_curve_names, supported_suite_names,
};
pub use server::{
    ClientAuthPem, TLS_1_2_AND_UP, TLS_1_3_ONLY, TlsStream, server_config, server_config_client_auth, server_config_params,
    server_config_client, server_config_with,
};

impl uniproxy_rt::AsyncStream for TlsStream {
    async fn recv(&self, buf: uniproxy_buf::Buf) -> (std::io::Result<usize>, uniproxy_buf::Buf) {
        TlsStream::recv(self, buf).await
    }
    async fn recv_first(&self, buf: fn() -> uniproxy_buf::Buf) -> (std::io::Result<usize>, uniproxy_buf::Buf) {
        TlsStream::recv_first(self, buf).await
    }
    async fn send_all(&self, buf: uniproxy_buf::Buf) -> (std::io::Result<()>, uniproxy_buf::Buf) {
        TlsStream::send_all(self, buf).await
    }
    fn may_post(&self, n: usize) -> bool {
        TlsStream::may_post(self, n)
    }
    fn post(&self, buf: uniproxy_buf::Buf) -> Result<(), uniproxy_buf::Buf> {
        TlsStream::post(self, buf)
    }
    fn has_posted(&self) -> bool {
        self.tcp().has_posted()
    }
    async fn settle(&self) {
        uniproxy_rt::AsyncStream::settle(self.tcp()).await;
    }
    async fn shutdown_write(&self) -> std::io::Result<()> {
        TlsStream::shutdown_write(self).await
    }
    fn leaving(&self) -> uniproxy_rt::Leaving {
        self.tcp().leaving()
    }
}

impl uniproxy_rt::AsyncStream for TlsClientStream {
    async fn recv(&self, buf: uniproxy_buf::Buf) -> (std::io::Result<usize>, uniproxy_buf::Buf) {
        TlsClientStream::recv(self, buf).await
    }
    async fn send_all(&self, buf: uniproxy_buf::Buf) -> (std::io::Result<()>, uniproxy_buf::Buf) {
        TlsClientStream::send_all(self, buf).await
    }
    async fn shutdown_write(&self) -> std::io::Result<()> {
        TlsClientStream::shutdown_write(self).await
    }
    fn leaving(&self) -> uniproxy_rt::Leaving {
        self.tcp().leaving()
    }
}

/// A store served by one listener, with the leaf of `pki` as its file `a.pem`. For the tests of the
/// modules, which need the process's certificates.
#[cfg(test)]
pub(crate) fn served_for_tests(pki: &ocsp_vectors::Pki) -> std::sync::Arc<ServedCerts> {
    use rustls::pki_types::PrivateKeyDer;
    let served = std::sync::Arc::new(ServedCerts::default());
    let listener = served.listener();
    let key = ocsp_vectors::pkcs8_leaf(pki);
    let pem = |label: &str, der: &[u8]| {
        use base64::Engine;
        let body = base64::engine::general_purpose::STANDARD.encode(der);
        format!("-----BEGIN {label}-----\n{body}\n-----END {label}-----\n")
    };
    let _ = PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(key.clone()));
    let chain = format!("{}{}", pem("CERTIFICATE", &pki.leaf), pem("CERTIFICATE", &pki.issuer));
    listener.add("a.pem", chain.as_bytes(), pem("PRIVATE KEY", &key).as_bytes(), &[]).unwrap();
    listener.publish();
    served
}

/// Internal entry points exposed for fuzz targets.
#[doc(hidden)]
pub mod fuzz {
    use std::sync::Arc;
    use std::time::Duration;

    use rustls::pki_types::CertificateDer;
    use rustls::server::ProducesTickets;

    use crate::forgiving::Forgiving;
    use crate::{ClientAuthPem, Details, Faults, Ignored, TicketKeys, info, ocsp, ocsp_der, tickets};

    pub fn read_der(mut input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
        let tlv = ocsp_der::read(&mut input)?;
        Some((tlv.tag, tlv.value, tlv.raw))
    }

    pub fn encode_der(tag: u8, content: &[u8]) -> Vec<u8> {
        ocsp_der::tlv(tag, content)
    }

    pub fn parse_der_cert(der: &[u8]) -> Option<(usize, usize, Option<String>)> {
        let cert = ocsp_der::cert(der)?;
        Some((cert.tbs.len(), cert.serial.len(), ocsp_der::aia_ocsp_uri(&cert)))
    }

    pub fn describe_cert(der: &[u8]) -> Details {
        info::describe(&CertificateDer::from(der))
    }

    pub fn parse_ocsp_response(resp: &[u8]) -> Option<(u8, i64, Option<i64>, usize)> {
        let parts = ocsp::Parts::read(resp).ok()?;
        Some((parts.status, parts.this_update, parts.next_update, parts.certs.len()))
    }

    pub fn check_ocsp(resp: &[u8], leaf: &[u8], issuer: &[u8], now: i64) -> Option<(i64, i64)> {
        let good = ocsp::check(resp, leaf, issuer, now).ok()?;
        Some((good.this_update, good.next_update))
    }

    /// What is found in a chain that is let pass with `ignored`. Nobody is trusted.
    pub fn pardon(leaf: &[u8], others: &[&[u8]], now: u64, ignored: Ignored) -> Option<Faults> {
        let algorithms = rustls::crypto::ring::default_provider().signature_verification_algorithms;
        let forgiving = Forgiving::new(ignored, Vec::new(), Arc::new(rustls::RootCertStore::empty()), None, algorithms).ok()?;
        let others: Vec<CertificateDer<'_>> = others.iter().map(|der| CertificateDer::from(*der)).collect();
        let now = rustls::pki_types::UnixTime::since_unix_epoch(Duration::from_secs(now));
        forgiving.pardon(&CertificateDer::from(leaf), &others, now).map(|shown| shown.faults)
    }

    #[allow(clippy::type_complexity)] // the same session as four readers see it
    pub fn ticket_roundtrip(
        keys: &Arc<TicketKeys>,
        payload: &[u8],
        ca_a: &[u8],
        ca_b: &[u8],
        raw_ticket: &[u8],
    ) -> (Option<Vec<u8>>, Option<Vec<u8>>, Option<Vec<u8>>, Option<Vec<u8>>) {
        let rules_a = tickets::Rules::of(
            Some(&ClientAuthPem { ca_pem: ca_a, required: true, crl_pem: None, verify_pem: None, ignored: Ignored::default() }),
            &[],
        );
        let rules_b = tickets::Rules::of(
            Some(&ClientAuthPem { ca_pem: ca_b, required: true, crl_pem: None, verify_pem: None, ignored: Ignored::default() }),
            &[],
        );
        let of_a = tickets::OfFile { keys: keys.clone(), rules: rules_a, lifetime: Duration::from_secs(3600) };
        let of_b = tickets::OfFile { keys: keys.clone(), rules: rules_b, lifetime: Duration::from_secs(3600) };
        let sealed = of_a.encrypt(payload);
        let same = sealed.as_deref().and_then(|t| of_a.decrypt(t));
        let other = sealed.as_deref().and_then(|t| of_b.decrypt(t));
        let tampered = sealed.and_then(|mut t| {
            if let Some(last) = t.last_mut() {
                *last ^= 1;
            }
            of_a.decrypt(&t)
        });
        let raw = of_a.decrypt(raw_ticket);
        (same, other, tampered, raw)
    }
}
