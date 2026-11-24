//! Certificate storage and SNI-based selection for the server side.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use rustls::crypto::ring::sign::any_supported_type;
use rustls::pki_types::pem::{Error as PemError, PemObject};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;

use crate::error::Error;

/// Certificates keyed by the DNS names they cover, with an optional default.
///
/// Selection for a ClientHello:
/// 1. the SNI name matches an exact DNS SAN (case-insensitive);
/// 2. else a wildcard SAN `*.parent` matches when the name is exactly one label longer than
///    `parent` (`a.example.com` matches `*.example.com`, `x.a.example.com` does not);
/// 3. else the default certificate, if one is set;
/// 4. else the handshake fails: no certificate is ever sent for a name it does not cover.
///
/// A client that sends no SNI gets the default certificate, or fails the same way.
#[derive(Default)]
pub struct CertStore {
    exact: HashMap<String, Arc<CertifiedKey>>,
    /// Keyed by the part after `*.`: `"example.com"` for `*.example.com`.
    wildcard: HashMap<String, Arc<CertifiedKey>>,
    default: Option<Arc<CertifiedKey>>,
    /// Names for `Debug` only; keys never leave this struct.
    names: Vec<String>,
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
        let ck = store.add_pem(cert, key)?;
        store.default = Some(ck);
        Ok(store)
    }

    /// Adds a certificate under the DNS names in its SAN list. Does not change the default.
    /// Returns the certified key so callers can inspect it; a name already registered is
    /// replaced by the later certificate.
    pub fn add_pem(&mut self, cert: &[u8], key: &[u8]) -> Result<Arc<CertifiedKey>, Error> {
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
        let ck = Arc::new(CertifiedKey::new(chain, signing));
        ck.keys_match()?;

        let names = dns_names(&ck.cert[0])?;
        for name in names {
            self.names.push(name.clone());
            if let Some(parent) = name.strip_prefix("*.") {
                self.wildcard.insert(parent.to_string(), ck.clone());
            } else {
                self.exact.insert(name, ck.clone());
            }
        }
        Ok(ck)
    }

    /// The certificate for `sni` under the rules above, without the default fallback.
    fn lookup(&self, sni: &str) -> Option<Arc<CertifiedKey>> {
        let name = sni.to_ascii_lowercase();
        if let Some(ck) = self.exact.get(&name) {
            return Some(ck.clone());
        }
        let (_, parent) = name.split_once('.')?;
        self.wildcard.get(parent).cloned()
    }
}

/// Lower-cased DNS SANs of a leaf certificate. Wildcards keep their `*.` prefix.
fn dns_names(leaf: &CertificateDer<'_>) -> Result<Vec<String>, Error> {
    let ee = webpki::EndEntityCert::try_from(leaf)
        .map_err(|e| Error::Pem(format!("certificate does not parse: {e:?}")))?;
    let names: Vec<String> = ee.valid_dns_names().map(str::to_ascii_lowercase).collect();
    if names.is_empty() {
        return Err(Error::NoDnsName);
    }
    Ok(names)
}

impl ResolvesServerCert for CertStore {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        match client_hello.server_name() {
            Some(sni) => self.lookup(sni).or_else(|| self.default.clone()),
            None => self.default.clone(),
        }
    }
}

impl fmt::Debug for CertStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CertStore")
            .field("names", &self.names)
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

    fn get(&self) -> Arc<CertStore> {
        self.current.read().unwrap_or_else(|p| p.into_inner()).clone()
    }
}

impl ResolvesServerCert for ReloadableCerts {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.get().resolve(client_hello)
    }
}
