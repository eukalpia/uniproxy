//! Certificate storage and SNI-based selection for the server side.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use rustls::crypto::ring::sign::any_supported_type;
use rustls::pki_types::pem::{Error as PemError, PemObject};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::sign::CertifiedKey;
use rustls::{SignatureAlgorithm, SignatureScheme};

use crate::error::Error;
use crate::ocsp;
use crate::sigalgs::{self, Certs};

/// Certificates keyed by the DNS names they cover, with an optional default.
///
/// Selection for a ClientHello:
/// 1. the SNI name matches an exact DNS SAN (case-insensitive);
/// 2. else a wildcard SAN `*.parent` matches when the name is exactly one label longer than
///    `parent` (`a.example.com` matches `*.example.com`, `x.a.example.com` does not);
/// 3. else the default certificate, if one is set;
/// 4. else the handshake fails: no certificate is ever sent for a name it does not cover.
///
/// A client that sends no SNI gets the default certificate, or one for an IP address (a client that connects
/// to an address names nothing), or fails the same way.
///
/// A name may have a certificate for each kind of key: RSA, and every curve. The client gets the
/// first it can verify, RSA last: its signatures cost many times more. Of two with the same kind of
/// key the first added is served, as in HAProxy.
#[derive(Default)]
pub struct CertStore {
    exact: HashMap<String, Choice>,
    /// Keyed by the part after `*.`: `"example.com"` for `*.example.com`.
    wildcard: HashMap<String, Choice>,
    default: Option<Arc<CertifiedKey>>,
    /// The first one that the configuration gives to an IP address.
    of_address: Option<Arc<CertifiedKey>>,
    /// Until when each stapled certificate may be stapled, keyed by the address of its key. A
    /// certificate whose response has expired is served without it.
    staples: HashMap<usize, i64>,
    /// The configured name of each certificate that has one, keyed by the address of its key
    /// (an address, so that the map is `Send`; the keys are kept alive by the store).
    names: HashMap<usize, Arc<str>>,
}

/// Why a certificate is served for a name. A better reason shuts out all the others.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Reason {
    /// The configuration gives it to the site of this name.
    ItsOwn,
    /// It is given to another site, but has this name as well.
    AnotherSites,
    /// It is one of many, and has this name.
    Common,
}

/// The certificates for one name, at most one for each kind of key.
struct Choice {
    reason: Reason,
    keys: Vec<Arc<CertifiedKey>>,
}

impl Choice {
    fn add(&mut self, reason: Reason, key: &Arc<CertifiedKey>) {
        if reason < self.reason {
            *self = Choice { reason, keys: Vec::new() };
        }
        let kind = sigalgs::kind(&*key.key);
        if reason == self.reason && self.keys.iter().all(|k| sigalgs::kind(&*k.key) != kind) {
            self.keys.push(key.clone());
            self.keys.sort_by_key(|k| k.key.algorithm() == SignatureAlgorithm::RSA);
        }
    }

    /// For a client that verifies `schemes`. If it can verify none of them, the handshake says so.
    fn pick(&self, schemes: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        let fits = |k: &&Arc<CertifiedKey>| k.key.choose_scheme(schemes).is_some();
        self.keys.iter().find(fits).or(self.keys.first()).cloned()
    }
}

impl CertStore {
    /// An empty store: every handshake fails until certificates are added.
    pub fn new() -> CertStore {
        CertStore::default()
    }

    /// A store holding one certificate chain and key, registered under its DNS names and set
    /// as the default certificate.
    ///
    /// `cert` is a PEM chain (leaf first); `key` is a PEM private key (PKCS#8, PKCS#1 RSA or
    /// SEC1 EC). The key must match the leaf certificate.
    pub fn from_pem(cert: &[u8], key: &[u8]) -> Result<CertStore, Error> {
        let mut store = CertStore::new();
        store.default = Some(store.add_pem(cert, key)?);
        Ok(store)
    }

    /// Adds a certificate under the DNS names in its SAN list. Does not change the default.
    /// Returns the certified key so callers can inspect it.
    pub fn add_pem(&mut self, cert: &[u8], key: &[u8]) -> Result<Arc<CertifiedKey>, Error> {
        let certified = certified_from_pem(cert, key)?;
        self.insert(&certified, &[]);
        Ok(certified.key)
    }

    /// The certificate for clients whose name has none.
    pub(crate) fn set_default(&mut self, certified: &Certified) {
        self.remember_staple(certified);
        self.default = Some(certified.key.clone());
    }

    fn remember_staple(&mut self, certified: &Certified) {
        if let Some(good) = certified.staple {
            self.staples.insert(Arc::as_ptr(&certified.key) as usize, good.expires());
        }
    }

    /// A key of this store as a handshake gets it, with the name it has (the name is read from the
    /// key that was chosen, before any change to it).
    pub(crate) fn served(&self, key: Arc<CertifiedKey>) -> (Arc<CertifiedKey>, Option<Arc<str>>) {
        let name = self.name_of(&key);
        let until = self.staples.get(&(Arc::as_ptr(&key) as usize)).copied();
        (as_served(key, until), name)
    }

    /// Remembers the configured `name` of a certificate that this store serves.
    pub(crate) fn name(&mut self, certified: &Certified, name: &str) {
        self.names.insert(Arc::as_ptr(&certified.key) as usize, Arc::from(name));
    }

    /// The configured name of `key`, when it has one and somebody wants to know.
    pub(crate) fn name_of(&self, key: &Arc<CertifiedKey>) -> Option<Arc<str>> {
        let kept = crate::keep::kept().cert_name;
        kept.then(|| self.names.get(&(Arc::as_ptr(key) as usize)).cloned()).flatten()
    }

    /// Whether a certificate is the default one: for clients whose name has none.
    pub(crate) fn has_default(&self) -> bool {
        self.default.is_some()
    }

    pub(crate) fn default_key(&self) -> Option<Arc<CertifiedKey>> {
        self.default.clone()
    }

    /// The certificate that covers `sni`, for a client that verifies `schemes`.
    pub(crate) fn pick(&self, sni: &str, schemes: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        self.find(sni)?.pick(schemes)
    }

    /// Whether no certificate is registered.
    pub(crate) fn is_empty(&self) -> bool {
        self.exact.is_empty() && self.wildcard.is_empty() && self.of_address.is_none()
    }

    /// Registers a checked certificate under its names. `sites`: the names of the sites that the
    /// configuration gives it to; it is served for those that it covers, whatever else there is.
    pub(crate) fn insert(&mut self, certified: &Certified, sites: &[String]) {
        self.remember_staple(certified);
        for site in sites.iter().filter(|s| certified.covers(s)) {
            self.add(site, Reason::ItsOwn, &certified.key);
        }
        if self.of_address.is_none() && certified.is_for_address(sites) {
            self.of_address = Some(certified.key.clone());
        }
        let reason = if sites.is_empty() { Reason::Common } else { Reason::AnotherSites };
        for name in &certified.names {
            self.add(name, reason, &certified.key);
        }
    }

    fn add(&mut self, name: &str, reason: Reason, key: &Arc<CertifiedKey>) {
        let (names, name) = match name.strip_prefix("*.") {
            Some(parent) => (&mut self.wildcard, parent),
            None => (&mut self.exact, name),
        };
        names.entry(name.to_ascii_lowercase()).or_insert_with(|| Choice { reason, keys: Vec::new() }).add(reason, key);
    }

    fn find(&self, sni: &str) -> Option<&Choice> {
        let name = sni.to_ascii_lowercase();
        self.exact.get(&name).or_else(|| self.wildcard.get(name.split_once('.')?.1))
    }

    #[cfg(test)]
    pub(crate) fn default_der(&self) -> Option<Vec<u8>> {
        self.default.as_ref().map(|key| key.cert[0].to_vec())
    }

    #[cfg(test)]
    pub(crate) fn served_to_all(&self, sni: &str) -> Option<Arc<CertifiedKey>> {
        self.find(sni)?.pick(&[])
    }

    /// Whether some certificate has the very name `sni`, in lower case.
    pub(crate) fn names(&self, sni: &str) -> bool {
        self.exact.contains_key(sni)
    }

    /// Whether some certificate covers `sni`, the default one not counted.
    pub(crate) fn covers(&self, sni: &str) -> bool {
        self.find(sni).is_some()
    }
}

/// A certificate that has passed the checks of [`certified_from_pem`]: its key matches its leaf,
/// and its names are known.
#[derive(Clone)]
pub(crate) struct Certified {
    pub(crate) key: Arc<CertifiedKey>,
    pub(crate) names: Vec<String>,
    /// The checked response that is stapled, when there is one.
    pub(crate) staple: Option<ocsp::Good>,
    /// The issuer of the leaf when the chain does not have it (HAProxy's `issuer`): only OCSP uses it.
    pub(crate) issuer: Option<CertificateDer<'static>>,
    /// The responses of this certificate are updated even when the process-wide switch is off.
    pub(crate) ocsp_update: bool,
}

impl Certified {
    /// The same certificate without its stapled response.
    pub(crate) fn unstapled(&self) -> Certified {
        let key = CertifiedKey { cert: self.key.cert.clone(), key: self.key.key.clone(), ocsp: None };
        Certified { key: Arc::new(key), names: self.names.clone(), staple: None, issuer: self.issuer.clone(), ocsp_update: self.ocsp_update }
    }

    /// The CertID (SHA-1) of the leaf as its issuer, the second certificate of the chain, names it.
    pub(crate) fn cert_id(&self) -> Option<crate::ocsp_der::CertId> {
        let leaf = crate::ocsp_der::cert(self.key.cert.first()?.as_ref())?;
        let issuer = crate::ocsp_der::cert(self.issuer_der()?.as_ref())?;
        Some(crate::ocsp_der::CertId::of(&leaf, &issuer, crate::ocsp_der::Hash::Sha1))
    }

    /// The issuer of the leaf: the one that was given, else the second certificate of the chain.
    pub(crate) fn issuer_der(&self) -> Option<&CertificateDer<'static>> {
        self.issuer.as_ref().or_else(|| self.key.cert.get(1))
    }

    /// The same certificate with `response` stapled to it, if the response is good for it at `now`.
    /// A response is checked against the issuer (see [`issuer_der`](Self::issuer_der)).
    pub(crate) fn staple(&self, response: &[u8], now: i64) -> Result<Certified, ocsp::Refusal> {
        let chain = &self.key.cert;
        let leaf = chain.first().ok_or(ocsp::Refusal::Malformed)?;
        let issuer = self.issuer_der().ok_or(ocsp::Refusal::NoIssuer)?;
        let good = ocsp::check(response, leaf, issuer, now)?;
        let key = CertifiedKey { cert: chain.clone(), key: self.key.key.clone(), ocsp: Some(response.to_vec()) };
        Ok(Certified { key: Arc::new(key), names: self.names.clone(), staple: Some(good), issuer: self.issuer.clone(), ocsp_update: self.ocsp_update })
    }

    /// Whether it is good for one of `sites` that is an IP address.
    pub(crate) fn is_for_address(&self, sites: &[String]) -> bool {
        let ips = sites.iter().filter_map(|s| s.parse::<std::net::IpAddr>().ok());
        ips.map(|ip| self.is_for(ip)).any(|is| is)
    }

    fn is_for(&self, ip: std::net::IpAddr) -> bool {
        let Some(leaf) = self.key.cert.first().and_then(|c| webpki::EndEntityCert::try_from(c).ok()) else { return false };
        leaf.verify_is_valid_for_subject_name(&rustls::pki_types::ServerName::IpAddress(ip.into())).is_ok()
    }

    /// Whether it is good for the site `host`, which may be a wildcard itself, or an IP address.
    pub(crate) fn covers(&self, host: &str) -> bool {
        if let Ok(ip) = host.parse() {
            return self.is_for(ip);
        }
        let parent = |name: &str| name.split_once('.').map(|(_, parent)| parent.to_ascii_lowercase());
        self.names.iter().any(|n| n.eq_ignore_ascii_case(host) || n.starts_with("*.") && parent(n) == parent(host))
    }
}

/// Parses a PEM chain (leaf first) and a PEM key, and checks that the key fits the leaf and
/// that the leaf has a DNS name. `cert` and `key` may be the same text: each reads its own
/// blocks.
pub(crate) fn certified_from_pem(cert: &[u8], key: &[u8]) -> Result<Certified, Error> {
    certified_for(cert, key, &[])
}

/// As [`certified_from_pem`], for `sites`: a certificate for one of them that is an IP address needs no DNS name.
pub(crate) fn certified_for(cert: &[u8], key: &[u8], sites: &[String]) -> Result<Certified, Error> {
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert)
        .collect::<Result<_, _>>()
        .map_err(|e| Error::Pem(e.to_string()))?;
    if chain.is_empty() {
        return Err(Error::MissingCertificate);
    }
    let key = PrivateKeyDer::from_pem_slice(key).map_err(|e| match e {
        PemError::NoItemsFound => Error::MissingKey,
        other => Error::Pem(other.to_string()),
    })?;
    let signing = any_supported_type(&key)?;
    let ck = CertifiedKey::new(chain, signing);
    ck.keys_match()?;
    let names = dns_names(&ck.cert[0])?;
    let certified = Certified { key: Arc::new(ck), names, staple: None, issuer: None, ocsp_update: false };
    if certified.names.is_empty() && !certified.is_for_address(sites) {
        return Err(Error::NoDnsName);
    }
    Ok(certified)
}

/// Whether `pem` holds a private key, so that it needs no separate key file.
pub fn pem_has_key(pem: &[u8]) -> bool {
    PrivateKeyDer::from_pem_slice(pem).is_ok()
}

/// Lower-cased DNS SANs of a leaf certificate. Wildcards keep their `*.` prefix.
fn dns_names(leaf: &CertificateDer<'_>) -> Result<Vec<String>, Error> {
    let ee = webpki::EndEntityCert::try_from(leaf)
        .map_err(|e| Error::Pem(format!("certificate does not parse: {e:?}")))?;
    Ok(ee.valid_dns_names().map(str::to_ascii_lowercase).collect())
}

impl CertStore {
    /// All that it holds. Some come more than once.
    pub fn keys(&self) -> impl Iterator<Item = &CertifiedKey> {
        let of_names = self.exact.values().chain(self.wildcard.values()).flat_map(|c| &c.keys);
        of_names.chain(&self.default).chain(&self.of_address).map(Arc::as_ref)
    }
}

/// The key as it may be served now. `staple_until` is when its stapled response stops being good
/// (None: it has none). After that the key goes out without the response. This is the one place
/// where that is decided: every way of picking a key, the store's and a crt-list line's, goes here.
pub(crate) fn as_served(key: Arc<CertifiedKey>, staple_until: Option<i64>) -> Arc<CertifiedKey> {
    match staple_until {
        Some(until) if now_secs() > until => Arc::new(CertifiedKey { cert: key.cert.clone(), key: key.key.clone(), ocsp: None }),
        _ => key,
    }
}

/// Seconds since the epoch. A clock before it gives `i64::MAX`: every staple is then expired, so
/// a broken clock staples nothing.
pub(crate) fn now_secs() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(i64::MAX, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

impl Certs for CertStore {
    fn choose(&self, sni: Option<&str>, schemes: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        let of_name = sni.and_then(|sni| self.pick(sni, schemes));
        let of_address = || self.of_address.clone().filter(|_| sni.is_none());
        let chosen = of_name.or_else(|| self.default_key()).or_else(of_address).map(|key| self.served(key));
        let (key, name) = match chosen {
            Some((key, name)) => (Some(key), name),
            None => (None, None),
        };
        crate::presented::chosen(&key, name);
        key
    }
}

impl fmt::Debug for CertStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CertStore")
            .field("names", &self.exact.keys())
            .field("wildcards", &self.wildcard.keys())
            .field("has_default", &self.default.is_some())
            .finish()
    }
}

/// A certificate store that can be swapped while the server runs (ACME renewals, reloads).
/// Handshakes read the current store under a short read lock; `replace` takes effect for
/// every handshake that starts afterwards.
#[derive(Debug)]
pub struct ReloadableCerts {
    current: std::sync::RwLock<Arc<CertStore>>,
}

impl ReloadableCerts {
    pub fn new(store: CertStore) -> ReloadableCerts {
        ReloadableCerts { current: std::sync::RwLock::new(Arc::new(store)) }
    }

    /// Installs `store` for new handshakes.
    pub fn replace(&self, store: CertStore) {
        *self.current.write().unwrap_or_else(|p| p.into_inner()) = Arc::new(store);
    }

    /// Whether every name has a certificate whose key can sign with one of `schemes`, as the default
    /// one can.
    pub fn check_sigalgs(&self, schemes: &[SignatureScheme]) -> Result<(), Error> {
        let store = self.get();
        let of_names = store.exact.values().chain(store.wildcard.values());
        let without = of_names.filter(|c| !c.keys.iter().any(|k| sigalgs::fits(k, schemes)));
        sigalgs::check_keys(without.flat_map(|c| &c.keys).chain(&store.default).map(Arc::as_ref), schemes)
    }

    pub(crate) fn get(&self) -> Arc<CertStore> {
        self.current.read().unwrap_or_else(|p| p.into_inner()).clone()
    }
}

impl Certs for ReloadableCerts {
    fn choose(&self, sni: Option<&str>, schemes: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        self.get().choose(sni, schemes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A key that can say what it is and which schemes it signs with, and nothing else.
    #[derive(Debug)]
    struct Only(SignatureAlgorithm, SignatureScheme);

    impl rustls::sign::SigningKey for Only {
        fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn rustls::sign::Signer>> {
            #[derive(Debug)]
            struct Signs(SignatureScheme);
            impl rustls::sign::Signer for Signs {
                fn sign(&self, _: &[u8]) -> Result<Vec<u8>, rustls::Error> {
                    unreachable!("nothing is signed here")
                }
                fn scheme(&self) -> SignatureScheme {
                    self.0
                }
            }
            offered.contains(&self.1).then(|| Box::new(Signs(self.1)) as Box<dyn rustls::sign::Signer>)
        }
        fn algorithm(&self) -> SignatureAlgorithm {
            self.0
        }
    }

    const EC: SignatureScheme = SignatureScheme::ECDSA_NISTP256_SHA256;
    const PSS: SignatureScheme = SignatureScheme::RSA_PSS_SHA256;

    fn certified(names: &[&str], alg: SignatureAlgorithm, scheme: SignatureScheme) -> Certified {
        let key = Arc::new(CertifiedKey::new(Vec::new(), Arc::new(Only(alg, scheme))));
        Certified { key, names: names.iter().map(|n| n.to_string()).collect(), staple: None, issuer: None, ocsp_update: false }
    }

    fn rsa(names: &[&str]) -> Certified {
        certified(names, SignatureAlgorithm::RSA, PSS)
    }

    fn ecdsa(names: &[&str]) -> Certified {
        certified(names, SignatureAlgorithm::ECDSA, EC)
    }

    fn is(store: &CertStore, name: &str, schemes: &[SignatureScheme], want: &Certified) -> bool {
        store.find(name).and_then(|c| c.pick(schemes)).is_some_and(|got| Arc::ptr_eq(&got, &want.key))
    }

    #[test]
    fn a_name_has_a_certificate_for_each_kind_of_key_and_rsa_is_the_last_resort() {
        let (r1, e1, r2, e2) = (rsa(&["a.test"]), ecdsa(&["a.test"]), rsa(&["a.test"]), ecdsa(&["a.test"]));
        let mut store = CertStore::new();
        for c in [&r1, &e1, &r2, &e2] {
            store.insert(c, &[]);
        }
        assert!(is(&store, "a.test", &[PSS, EC], &e1), "the client can do both");
        assert!(is(&store, "A.test", &[PSS], &r1), "an old client without ECDSA");
        assert!(is(&store, "a.test", &[SignatureScheme::ED25519], &e1), "neither: the handshake fails with a reason");
    }

    #[test]
    fn a_better_reason_shuts_out_the_others_in_any_order() {
        let (common, own, neighbour) = (ecdsa(&["a.test", "b.test"]), rsa(&["a.test", "c.test"]), rsa(&["b.test"]));
        let files: [(&Certified, &[String]); 3] = [(&common, &[]), (&own, &["a.test".into()]), (&neighbour, &["x.test".into()])];
        for order in [[0, 1, 2], [2, 1, 0], [1, 0, 2]] {
            let mut store = CertStore::new();
            for i in order {
                store.insert(files[i].0, files[i].1);
            }
            assert!(is(&store, "a.test", &[PSS, EC], &own), "{order:?}");
            assert!(is(&store, "b.test", &[PSS, EC], &neighbour), "{order:?}");
            assert!(!store.covers("x.test"), "no certificate goes out for a name that it does not have");
        }
    }

    /// RFC 8738: the browser asks for no name when it goes to an address.
    #[test]
    fn a_certificate_for_an_address_is_for_clients_without_a_name() {
        let of = |names: &[&str]| {
            let signed = rcgen::generate_simple_self_signed(names.iter().map(|n| n.to_string()).collect::<Vec<_>>()).unwrap();
            (signed.cert.pem(), signed.signing_key.serialize_pem())
        };
        let sites = |s: &[&str]| s.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let (cert, key) = of(&["192.0.2.1", "2001:db8::1"]);
        assert!(matches!(certified_from_pem(cert.as_bytes(), key.as_bytes()), Err(Error::NoDnsName)));
        assert!(matches!(certified_for(cert.as_bytes(), key.as_bytes(), &sites(&["192.0.2.2", "a.test"])), Err(Error::NoDnsName)));
        for given in ["192.0.2.1", "2001:db8::1"] {
            let c = certified_for(cert.as_bytes(), key.as_bytes(), &sites(&[given])).unwrap();
            assert!(c.covers(given) && !c.covers("192.0.2.2") && !c.covers("a.test"));
            let mut store = CertStore::new();
            store.insert(&ecdsa(&["a.test"]), &[]);
            assert!(store.choose(None, &[EC]).is_none());
            store.insert(&c, &sites(&[given]));
            assert!(Arc::ptr_eq(&store.choose(None, &[EC]).unwrap(), &c.key));
            assert!(store.choose(Some("b.test"), &[EC]).is_none(), "a name that nobody has gets none");
        }
    }

    #[test]
    fn a_wildcard_covers_one_label() {
        let w = ecdsa(&["*.a.test"]);
        for (host, want) in [("b.a.test", true), ("*.a.test", true), ("B.A.test", true), ("a.test", false), ("c.b.a.test", false), ("*", false)] {
            assert_eq!(w.covers(host), want, "{host}");
        }
    }
}
