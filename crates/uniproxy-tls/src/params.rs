//! TLS parameters: protocol versions, cipher suites and curves, by the names HAProxy and
//! OpenSSL use, and the rustls objects behind them.
//!
//! Only what rustls with the `ring` provider ships is listed. Anything else is a configuration
//! error, never a silent fallback: a name the operator wrote must be the one in use.

use std::sync::Arc;
use std::time::Duration;

use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::version::{TLS12, TLS13};
use rustls::{CipherSuite, NamedGroup, SignatureScheme, SupportedCipherSuite, SupportedProtocolVersion};

use crate::error::Error;
use crate::tickets::TicketKeys;

/// A TLS protocol version. TLS 1.0 and 1.1 do not exist here: rustls does not implement them,
/// and they are too weak to offer (RFC 8996).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TlsVersion {
    #[default]
    Tls12,
    Tls13,
}

/// Whose list decides which of the suites that both sides have is taken.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum CipherOrder {
    /// The client's: it knows what its hardware is fast at.
    #[default]
    Client,
    /// The server's: `cipher_suites`, in the order it is written.
    Server,
}

impl CipherOrder {
    pub fn as_str(self) -> &'static str {
        match self {
            CipherOrder::Client => "client",
            CipherOrder::Server => "server",
        }
    }
}

/// Cipher suites by (rustls id, IANA name, OpenSSL name). Both spellings are accepted, in any
/// case. TLS 1.3 suites have the same name in both.
const SUITES: &[(CipherSuite, &str, &str)] = &[
    (CipherSuite::TLS13_AES_256_GCM_SHA384, "TLS_AES_256_GCM_SHA384", "TLS_AES_256_GCM_SHA384"),
    (CipherSuite::TLS13_AES_128_GCM_SHA256, "TLS_AES_128_GCM_SHA256", "TLS_AES_128_GCM_SHA256"),
    (CipherSuite::TLS13_CHACHA20_POLY1305_SHA256, "TLS_CHACHA20_POLY1305_SHA256", "TLS_CHACHA20_POLY1305_SHA256"),
    (
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        "ECDHE-ECDSA-AES256-GCM-SHA384",
    ),
    (
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        "ECDHE-ECDSA-AES128-GCM-SHA256",
    ),
    (
        CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
        "ECDHE-ECDSA-CHACHA20-POLY1305",
    ),
    (
        CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        "ECDHE-RSA-AES256-GCM-SHA384",
    ),
    (
        CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        "ECDHE-RSA-AES128-GCM-SHA256",
    ),
    (
        CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        "ECDHE-RSA-CHACHA20-POLY1305",
    ),
];

/// Curves by (rustls group, canonical name, accepted aliases). The aliases are the names of the
/// same curve in OpenSSL and in SEC 2.
const CURVES: &[(NamedGroup, &str, &[&str])] = &[
    (NamedGroup::X25519, "X25519", &[]),
    (NamedGroup::secp256r1, "P-256", &["prime256v1", "secp256r1"]),
    (NamedGroup::secp384r1, "P-384", &["secp384r1"]),
];

/// Every cipher suite name that is accepted, for error messages: `IANA (OpenSSL)`.
pub fn supported_suite_names() -> Vec<String> {
    SUITES
        .iter()
        .map(|(_, iana, ossl)| if iana == ossl { iana.to_string() } else { format!("{iana} ({ossl})") })
        .collect()
}

/// Every curve name that is accepted, for error messages.
pub fn supported_curve_names() -> Vec<String> {
    CURVES
        .iter()
        .map(|(_, name, aliases)| {
            if aliases.is_empty() { name.to_string() } else { format!("{name} ({})", aliases.join(", ")) }
        })
        .collect()
}

/// The protocol version a cipher suite name belongs to, or `None` for an unknown name.
pub fn suite_version(name: &str) -> Option<TlsVersion> {
    let (id, _, _) = find_suite(name)?;
    Some(id_version(id))
}

fn id_version(id: CipherSuite) -> TlsVersion {
    match id {
        CipherSuite::TLS13_AES_256_GCM_SHA384
        | CipherSuite::TLS13_AES_128_GCM_SHA256
        | CipherSuite::TLS13_CHACHA20_POLY1305_SHA256 => TlsVersion::Tls13,
        _ => TlsVersion::Tls12,
    }
}

/// The IANA name of a cipher suite, the spelling this build writes into a configuration.
pub fn suite_iana_name(name: &str) -> Option<&'static str> {
    find_suite(name).map(|(_, iana, _)| iana)
}

/// The IANA names of every cipher suite of a protocol version that this build has.
pub fn suites_of_version(version: TlsVersion) -> Vec<&'static str> {
    SUITES.iter().filter(|(id, _, _)| id_version(*id) == version).map(|(_, iana, _)| *iana).collect()
}

/// The canonical name of a curve (`P-256`, not `prime256v1`), or `None` for an unknown one.
pub fn curve_canonical_name(name: &str) -> Option<&'static str> {
    CURVES
        .iter()
        .find(|(_, canonical, aliases)| canonical.eq_ignore_ascii_case(name) || aliases.iter().any(|a| a.eq_ignore_ascii_case(name)))
        .map(|(_, canonical, _)| *canonical)
}

/// The canonical names of every curve that this build has.
pub fn curve_names() -> Vec<&'static str> {
    CURVES.iter().map(|(_, canonical, _)| *canonical).collect()
}

/// Whether `name` is a curve this build supports (any accepted spelling).
pub fn is_curve(name: &str) -> bool {
    find_curve(name).is_some()
}

/// Whether `name` is a cipher suite this build supports (any accepted spelling).
pub fn is_cipher_suite(name: &str) -> bool {
    find_suite(name).is_some()
}

fn find_suite(name: &str) -> Option<(CipherSuite, &'static str, &'static str)> {
    SUITES
        .iter()
        .find(|(_, iana, ossl)| iana.eq_ignore_ascii_case(name) || ossl.eq_ignore_ascii_case(name))
        .copied()
}

fn find_curve(name: &str) -> Option<NamedGroup> {
    CURVES
        .iter()
        .find(|(_, canonical, aliases)| {
            canonical.eq_ignore_ascii_case(name) || aliases.iter().any(|a| a.eq_ignore_ascii_case(name))
        })
        .map(|(group, _, _)| *group)
}

/// The canonical name of a curve rustls negotiated, for logs and the `Negotiated` report.
pub fn curve_name(group: NamedGroup) -> Option<&'static str> {
    CURVES.iter().find(|(g, _, _)| *g == group).map(|(_, name, _)| *name)
}

/// Resolves cipher suite names to the ring suites, in the order given.
fn suites_of(names: &[String]) -> Result<Vec<SupportedCipherSuite>, Error> {
    let mut out = Vec::with_capacity(names.len());
    for name in names {
        let (id, _, _) = find_suite(name).ok_or_else(|| {
            Error::Param(format!(
                "unknown cipher suite \"{name}\"; supported: {}",
                supported_suite_names().join(", ")
            ))
        })?;
        let suite = rustls::crypto::ring::ALL_CIPHER_SUITES
            .iter()
            .copied()
            .find(|s| s.suite() == id)
            .ok_or_else(|| Error::Param(format!("cipher suite \"{name}\" is not available in this build")))?;
        out.push(suite);
    }
    Ok(out)
}

/// Resolves curve names to the ring key exchange groups, in the order given.
fn groups_of(names: &[String]) -> Result<Vec<&'static dyn SupportedKxGroup>, Error> {
    let mut out: Vec<&'static dyn SupportedKxGroup> = Vec::with_capacity(names.len());
    for name in names {
        let group = find_curve(name).ok_or_else(|| {
            Error::Param(format!("unknown curve \"{name}\"; supported: {}", supported_curve_names().join(", ")))
        })?;
        let kx = rustls::crypto::ring::ALL_KX_GROUPS
            .iter()
            .copied()
            .find(|g| g.name() == group)
            .ok_or_else(|| Error::Param(format!("curve \"{name}\" is not available in this build")))?;
        out.push(kx);
    }
    Ok(out)
}

/// The TLS settings of one listener or one backend connection.
///
/// `cipher_suites` and `curves` empty means the provider's full list (the default). A non-empty
/// list is a whitelist: a suite that is not in it is never offered or accepted.
#[derive(Debug, Clone)]
pub struct TlsParams {
    /// The lowest version accepted (`min_version`).
    pub min: TlsVersion,
    /// The highest version accepted (`max_version`).
    pub max: TlsVersion,
    /// Names from [`supported_suite_names`] (either spelling). Empty: all of them.
    pub cipher_suites: Vec<String>,
    /// Of a server only: a client has its own order by `cipher_suites`.
    pub cipher_order: CipherOrder,
    /// Names from [`supported_curve_names`]. Empty: all of them.
    pub curves: Vec<String>,
    /// Stateless session tickets (TLS 1.2 tickets and TLS 1.3 resumption). `false` keeps
    /// resumption to the session ID cache (HAProxy `no-tls-tickets`).
    pub tickets: bool,
    /// What the server signs with (`sigalgs`). Empty: whatever its key can do.
    pub sigalgs: Vec<SignatureScheme>,
    /// What the client signs with, if it shows a certificate (`client-sigalgs`).
    pub client_sigalgs: Vec<SignatureScheme>,
    /// `None`: random ones, which change all the time.
    pub ticket_keys: Option<Arc<TicketKeys>>,
    /// Of a server: a ticket that it gives opens only at listeners of this name, also where several have
    /// one file of keys. `None`: at all those that have no name.
    pub tickets_at: Option<Arc<str>>,
    /// How long a client may come back with a session (`tune.ssl.lifetime`).
    pub session_lifetime: Duration,
    /// The most sessions of clients without tickets that are kept (`tune.ssl.cachesize`). 0: none.
    pub session_cache: usize,
    /// Of a server: its certificates go out compressed (`tune.ssl.certificate-compression`).
    pub cert_compression: bool,
    /// Of a server: a client that comes back may send its first request before the handshake is over ([`crate::EarlyData`]).
    /// Its session is kept here then, and not in a ticket (`allow-0rtt`).
    pub early_data: bool,
    /// Of a server: the most bytes in one record (`tune.ssl.hard-maxrecord`). `None`: as many as TLS
    /// allows.
    pub max_record: Option<u16>,
}

impl Default for TlsParams {
    fn default() -> Self {
        TlsParams {
            min: TlsVersion::Tls12,
            max: TlsVersion::Tls13,
            cipher_suites: Vec::new(),
            cipher_order: CipherOrder::Client,
            curves: Vec::new(),
            tickets: true,
            sigalgs: Vec::new(),
            client_sigalgs: Vec::new(),
            ticket_keys: None,
            tickets_at: None,
            session_lifetime: Duration::from_secs(300),
            session_cache: 20_000,
            cert_compression: true,
            early_data: false,
            max_record: None,
        }
    }
}

impl TlsParams {
    /// The protocol versions between `min` and `max`, for rustls.
    pub fn versions(&self) -> Result<Vec<&'static SupportedProtocolVersion>, Error> {
        if self.min > self.max {
            return Err(Error::Param(format!("min_version {:?} is above max_version {:?}", self.min, self.max)));
        }
        let mut out = Vec::new();
        if self.min <= TlsVersion::Tls12 && self.max >= TlsVersion::Tls12 {
            out.push(&TLS12);
        }
        if self.max >= TlsVersion::Tls13 {
            out.push(&TLS13);
        }
        Ok(out)
    }

    /// The crypto provider with the suites and curves of these parameters. Without a list it is
    /// the plain `ring` provider, so the defaults change nothing.
    ///
    /// Fails when an allowed version has no suite left, because rustls would then refuse every
    /// client of that version.
    pub fn provider(&self) -> Result<CryptoProvider, Error> {
        let base = rustls::crypto::ring::default_provider();
        if self.cipher_suites.is_empty() && self.curves.is_empty() {
            return Ok(base);
        }
        let suites = if self.cipher_suites.is_empty() {
            base.cipher_suites.clone()
        } else {
            suites_of(&self.cipher_suites)?
        };
        let groups = if self.curves.is_empty() { base.kx_groups.clone() } else { groups_of(&self.curves)? };
        let provider = CryptoProvider { cipher_suites: suites, kx_groups: groups, ..base };
        for version in self.versions()? {
            let v = version.version;
            if !provider.cipher_suites.iter().any(|s| s.version().version == v) {
                return Err(Error::Param(format!(
                    "cipher_suites has no suite for TLS {}, which is allowed by min_version and max_version",
                    if v == rustls::ProtocolVersion::TLSv1_2 { "1.2" } else { "1.3" }
                )));
            }
        }
        Ok(provider)
    }

    /// Every check that needs no handshake: the versions, the names and the suite coverage.
    pub fn validate(&self) -> Result<(), Error> {
        self.provider().map(|_| ())
    }
}

/// The certificate revocation lists in a PEM file. Each one must parse: a list that cannot be
/// read would leave revoked certificates accepted, so the caller stops instead.
pub fn crls_from_pem(pem: &[u8]) -> Result<Vec<rustls::pki_types::CertificateRevocationListDer<'static>>, Error> {
    use rustls::pki_types::{CertificateRevocationListDer, pem::PemObject};
    let mut out = Vec::new();
    for der in CertificateRevocationListDer::pem_slice_iter(pem) {
        let der = der.map_err(|e| Error::Crl(e.to_string()))?;
        webpki::BorrowedCertRevocationList::from_der(&der).map_err(|e| Error::Crl(format!("{e:?}")))?;
        out.push(der);
    }
    if out.is_empty() {
        return Err(Error::Crl("no X509 CRL in the PEM input".into()));
    }
    Ok(out)
}
