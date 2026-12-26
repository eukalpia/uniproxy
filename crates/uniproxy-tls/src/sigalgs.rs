//! The signature algorithms of a side (`sigalgs`, `client-sigalgs`). rustls knows no list of them, so it
//! is kept where rustls asks: a key signs with nothing else, and nothing else is asked of the peer or
//! taken from it.

use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, SubjectPublicKeyInfoDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::{CertifiedKey, Signer, SigningKey};
use rustls::{DigitallySignedStruct, DistinguishedName, PeerMisbehaved, SignatureAlgorithm, SignatureScheme};

use crate::crl_info::Terms;
use crate::error::Error;
use crate::forgiving::Forgiving;
use crate::tickets::Shown;
use crate::way::Checks;

/// All that rustls has with `ring`: the name of OpenSSL and that of TLS.
const NAMES: &[(&str, &str, SignatureScheme)] = &[
    ("ECDSA+SHA256", "ecdsa_secp256r1_sha256", SignatureScheme::ECDSA_NISTP256_SHA256),
    ("ECDSA+SHA384", "ecdsa_secp384r1_sha384", SignatureScheme::ECDSA_NISTP384_SHA384),
    ("RSA-PSS+SHA256", "rsa_pss_rsae_sha256", SignatureScheme::RSA_PSS_SHA256),
    ("RSA-PSS+SHA384", "rsa_pss_rsae_sha384", SignatureScheme::RSA_PSS_SHA384),
    ("RSA-PSS+SHA512", "rsa_pss_rsae_sha512", SignatureScheme::RSA_PSS_SHA512),
    ("RSA+SHA256", "rsa_pkcs1_sha256", SignatureScheme::RSA_PKCS1_SHA256),
    ("RSA+SHA384", "rsa_pkcs1_sha384", SignatureScheme::RSA_PKCS1_SHA384),
    ("RSA+SHA512", "rsa_pkcs1_sha512", SignatureScheme::RSA_PKCS1_SHA512),
    ("ed25519", "ed25519", SignatureScheme::ED25519),
];

fn scheme(name: &str) -> Option<SignatureScheme> {
    let found = NAMES.iter().find(|(openssl, tls, _)| name.eq_ignore_ascii_case(openssl) || name.eq_ignore_ascii_case(tls));
    found.map(|(_, _, scheme)| *scheme)
}

pub fn is_name(name: &str) -> bool {
    scheme(name).is_some()
}

/// Every name, as OpenSSL writes it.
pub fn names() -> Vec<String> {
    NAMES.iter().map(|(openssl, ..)| (*openssl).to_owned()).collect()
}

/// Whether OpenSSL has a signature algorithm of this name, by what the names are made of.
fn is_of_openssl(name: &str) -> bool {
    const KEYS: &[&str] = &["RSA", "RSA-PSS", "PSS", "DSA", "ECDSA"];
    const HASHES: &[&str] = &["MD5", "SHA1", "SHA224", "SHA256", "SHA384", "SHA512"];
    const SCHEMES: &[&str] = &[
        "ed448", "ecdsa_secp521r1_sha512", "ecdsa_sha224", "ecdsa_sha1", "rsa_pss_pss_sha256", "rsa_pss_pss_sha384", "rsa_pss_pss_sha512",
        "rsa_pkcs1_sha224", "rsa_pkcs1_sha1", "dsa_sha256", "dsa_sha384", "dsa_sha512", "dsa_sha224", "dsa_sha1", "sm2sig_sm3",
        "ecdsa_brainpoolP256r1tls13_sha256", "ecdsa_brainpoolP384r1tls13_sha384", "ecdsa_brainpoolP512r1tls13_sha512",
        "mldsa44", "mldsa65", "mldsa87",
    ];
    let has = |all: &[&str], word: &str| all.iter().any(|one| one.eq_ignore_ascii_case(word));
    has(SCHEMES, name) || name.split_once('+').is_some_and(|(key, hash)| has(KEYS, key) && has(HASHES, hash))
}

/// The algorithms of a list `ECDSA+SHA256:RSA-PSS+SHA256` as OpenSSL reads it, and the names of it that rustls has nothing
/// for. A list only takes away, so without these it lets nobody in whom it kept out. Nothing left is an error,
/// and so is a name that OpenSSL has not, unless there is a `?` before it.
pub fn read(list: &str) -> Result<(Vec<String>, Vec<String>), Error> {
    let (mut read, mut skipped) = (Vec::new(), Vec::new());
    for word in list.split(':').map(str::trim) {
        let name = word.strip_prefix('?').unwrap_or(word);
        // (OpenSSL has two words for one.)
        let known = name.get(..4).filter(|start| start.eq_ignore_ascii_case("PSS+")).map(|_| format!("RSA-{name}"));
        let known = known.as_deref().unwrap_or(name);
        if is_name(known) {
            read.push(known.to_owned());
        } else if is_of_openssl(name) || word.starts_with('?') {
            skipped.push(name.to_owned());
        } else {
            return Err(unknown(name));
        }
    }
    match skipped.first().filter(|_| read.is_empty()) {
        Some(name) => Err(unknown(name)),
        None => Ok((read, skipped)),
    }
}

fn unknown(name: &str) -> Error {
    Error::Param(format!("алгоритма подписи \"{name}\" в rustls нет, есть {}", names().join(", ")))
}

/// In the order of `names`, each one once.
pub fn schemes(names: &[String]) -> Result<Vec<SignatureScheme>, Error> {
    let mut all = Vec::new();
    for name in names {
        let scheme = scheme(name).ok_or_else(|| unknown(name))?;
        if !all.contains(&scheme) {
            all.push(scheme);
        }
    }
    Ok(all)
}

/// The one algorithm that every key with its algorithm and curve signs with.
pub(crate) fn kind(key: &dyn SigningKey) -> Option<SignatureScheme> {
    NAMES.iter().map(|(.., scheme)| *scheme).find(|s| key.choose_scheme(&[*s]).is_some())
}

/// An error, if there is a key among `keys` that cannot sign with any of `schemes`: every handshake with
/// it would fail.
pub fn check_keys<'k>(keys: impl IntoIterator<Item = &'k CertifiedKey>, schemes: &[SignatureScheme]) -> Result<(), Error> {
    match keys.into_iter().find(|key| !fits(key, schemes)) {
        Some(key) => Err(Error::Param(format!("ни один алгоритм подписи списка не подходит ключу {:?} сертификата", key.key.algorithm()))),
        None => Ok(()),
    }
}

pub(crate) fn fits(key: &CertifiedKey, schemes: &[SignatureScheme]) -> bool {
    schemes.is_empty() || key.key.choose_scheme(schemes).is_some()
}

/// An empty list limits nothing, here and below.
pub fn limit_key(key: Arc<dyn SigningKey>, schemes: &[SignatureScheme]) -> Arc<dyn SigningKey> {
    if schemes.is_empty() {
        return key;
    }
    Arc::new(Limited { key, schemes: schemes.into() })
}

#[derive(Debug)]
struct Limited {
    key: Arc<dyn SigningKey>,
    schemes: Arc<[SignatureScheme]>,
}

impl SigningKey for Limited {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        // The first of ours that the peer takes, not the other way round.
        self.schemes
            .iter()
            .filter(|s| offered.contains(s))
            .find_map(|s| self.key.choose_scheme(&[*s]))
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        self.key.public_key()
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        self.key.algorithm()
    }
}

/// The certificates of a listener.
pub trait Certs: std::fmt::Debug + Send + Sync {
    /// The certificate for a client that asks for `sni`. `schemes`: the signatures that the client
    /// verifies and the listener makes.
    fn choose(&self, sni: Option<&str>, schemes: &[SignatureScheme]) -> Option<Arc<CertifiedKey>>;
}

/// The certificates of a listener, which signs with `schemes` only.
#[derive(Debug)]
pub(crate) struct Presenter {
    certs: Arc<dyn Certs>,
    schemes: Arc<[SignatureScheme]>,
    /// The listener agrees on `acme-tls/1`. Another one has no part in a validation (RFC 8737 section 3).
    validates: bool,
    /// What it checks the certificates of its clients with, if it asks for them.
    checks: Option<Arc<Checks>>,
}

impl Presenter {
    /// `protocols`: the ALPN list of the listener.
    pub fn new(certs: Arc<dyn Certs>, schemes: &[SignatureScheme], protocols: &[Vec<u8>]) -> Presenter {
        let validates = protocols.iter().any(|p| p == crate::alpn_challenge::PROTOCOL);
        Presenter { certs, schemes: schemes.into(), validates, checks: None }
    }

    pub fn checking(self, checks: Option<Arc<Checks>>) -> Presenter {
        Presenter { checks, ..self }
    }

    fn choose(&self, sni: Option<&str>, schemes: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        let key = self.certs.choose(sni, schemes);
        if let Some(checks) = &self.checks {
            crate::presented::checked_with(checks);
        }
        key
    }
}

impl ResolvesServerCert for Presenter {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        // An ordinary handshake pays for one comparison here; a validation client gets only its
        // challenge certificate, or none.
        if self.validates && crate::alpn_challenge::only_acme(&hello) {
            return crate::alpn_challenge::certificate_for(&hello);
        }
        if self.schemes.is_empty() {
            return self.choose(hello.server_name(), hello.signature_schemes());
        }
        // (With none in common any will do: its key says that it cannot sign.)
        let common: Vec<SignatureScheme> = hello.signature_schemes().iter().copied().filter(|s| self.schemes.contains(s)).collect();
        let key = self.choose(hello.server_name(), &common)?;
        Some(Arc::new(CertifiedKey {
            cert: key.cert.clone(),
            key: Arc::new(Limited { key: key.key.clone(), schemes: self.schemes.clone() }),
            ocsp: key.ocsp.clone(),
        }))
    }
}

pub fn limit_server(inner: Arc<dyn ServerCertVerifier>, schemes: &[SignatureScheme]) -> Arc<dyn ServerCertVerifier> {
    if schemes.is_empty() {
        return inner;
    }
    Arc::new(LimitedServer { inner, schemes: schemes.into() })
}

/// A peer may not sign with what it was not asked for.
fn allowed(schemes: &[SignatureScheme], dss: &DigitallySignedStruct) -> Result<(), rustls::Error> {
    if schemes.contains(&dss.scheme) {
        Ok(())
    } else {
        Err(rustls::Error::PeerMisbehaved(PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme))
    }
}

/// Wraps a client certificate verifier so that the end of every verified chain, and of the revocation
/// lists that it needs, is recorded for the handshake's session ticket or cache entry. So are the errors of a
/// certificate that the operator lets pass.
#[derive(Debug)]
pub(crate) struct NotingClients {
    inner: Arc<dyn ClientCertVerifier>,
    lists: Terms,
    /// `None`: no error is ignored.
    forgiving: Option<Forgiving>,
}

impl NotingClients {
    pub fn new(inner: Arc<dyn ClientCertVerifier>, lists: Terms, forgiving: Option<Forgiving>) -> NotingClients {
        NotingClients { inner, lists, forgiving }
    }
}

impl ClientCertVerifier for NotingClients {
    fn offer_client_auth(&self) -> bool {
        self.inner.offer_client_auth()
    }

    fn client_auth_mandatory(&self) -> bool {
        self.inner.client_auth_mandatory()
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.inner.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        let shown = match self.inner.verify_client_cert(end_entity, intermediates, now) {
            Ok(_) => Shown::good(crate::tickets::chain_until(end_entity, intermediates, &self.lists)),
            Err(why) => {
                let pardoned = self.forgiving.as_ref().and_then(|forgiving| forgiving.pardon(end_entity, intermediates, now));
                pardoned.ok_or(why)?
            }
        };
        crate::tickets::note_shown(shown);
        // (Whether the client holds its key is checked after this, by the signatures below.)
        Ok(ClientCertVerified::assertion())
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

#[derive(Debug)]
pub(crate) struct LimitedClients {
    inner: Arc<dyn ClientCertVerifier>,
    schemes: Arc<[SignatureScheme]>,
}

impl LimitedClients {
    pub fn new(inner: Arc<dyn ClientCertVerifier>, schemes: &[SignatureScheme]) -> LimitedClients {
        LimitedClients { inner, schemes: schemes.into() }
    }
}

impl ClientCertVerifier for LimitedClients {
    fn offer_client_auth(&self) -> bool {
        self.inner.offer_client_auth()
    }

    fn client_auth_mandatory(&self) -> bool {
        self.inner.client_auth_mandatory()
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.inner.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        self.inner.verify_client_cert(end_entity, intermediates, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        allowed(&self.schemes, dss)?;
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        allowed(&self.schemes, dss)?;
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes.to_vec()
    }
}

#[derive(Debug)]
struct LimitedServer {
    inner: Arc<dyn ServerCertVerifier>,
    schemes: Arc<[SignatureScheme]>,
}

impl ServerCertVerifier for LimitedServer {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &rustls::pki_types::ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.inner.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        allowed(&self.schemes, dss)?;
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        allowed(&self.schemes, dss)?;
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes.to_vec()
    }
}
