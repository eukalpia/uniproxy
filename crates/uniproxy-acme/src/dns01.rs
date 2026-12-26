//! DNS-01 (RFC 8555 section 8.4): the TXT record that proves a name, and the store where the
//! client publishes what the operator must create.
//!
//! The client does not touch the DNS provider. It records the name and the value of each TXT
//! record here; the record is then created by the operator or by a tool, and the client waits
//! for the readiness that the configuration asks for before the CA is told to check.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use ring::digest::{SHA256, digest};

use crate::jws::b64;

/// Most entries the store holds: one per authorization of an order, and orders have at most 100
/// names.
const MAX_ENTRIES: usize = 100;

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// One TXT record the operator has to create.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Which one it is: orders that run at the same time may have records of the same name.
    id: u64,
    /// The certificate that is ordered.
    pub cert: String,
    /// The identifier the record proves, without a wildcard: `example.com` for `*.example.com`.
    pub domain: String,
    /// The record's name: `_acme-challenge.<domain>`.
    pub record: String,
    /// The record's value: base64url of the SHA-256 of the key authorization.
    pub value: String,
    /// Whether the readiness signal has come (`cli`, see [`DnsChallenges::set_ready`]).
    pub ready: bool,
    /// The authorization is the wildcard one (`*.<domain>` in the order).
    pub wildcard: bool,
}

/// The TXT records the client is waiting for, shared with whoever publishes them. Clones share
/// the same list.
#[derive(Clone, Debug, Default)]
pub struct DnsChallenges {
    inner: Arc<RwLock<Vec<Entry>>>,
}

impl DnsChallenges {
    /// An empty store.
    pub fn new() -> DnsChallenges {
        DnsChallenges::default()
    }

    /// A copy of the entries, in the order they were published.
    pub fn entries(&self) -> Vec<Entry> {
        self.read().clone()
    }

    /// Marks every record for `domain`, wildcard or not, as created. Returns `false` if no
    /// challenge is waiting for `domain`.
    pub fn set_ready(&self, domain: &str) -> bool {
        let mut list = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let mut found = false;
        for e in list.iter_mut().filter(|e| e.domain == domain) {
            e.ready = true;
            found = true;
        }
        found
    }

    /// `acme challenge_ready <cert> domain <identifier>`: marks the one record of `identifier` for the
    /// certificate `cert`: `example.com` selects the non-wildcard authorization, `*.example.com` the
    /// wildcard one. Returns `false` if none is waiting for it.
    pub fn set_ready_identifier(&self, cert: &str, identifier: &str) -> bool {
        let (domain, wildcard) = match identifier.strip_prefix("*.") {
            Some(rest) => (rest, true),
            None => (identifier, false),
        };
        let mut list = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let mut found = false;
        for e in list.iter_mut().filter(|e| e.cert == cert && e.domain == domain && e.wildcard == wildcard) {
            e.ready = true;
            found = true;
        }
        found
    }

    /// How many records of the certificate `cert` are still waiting for their readiness signal.
    pub fn waiting(&self, cert: &str) -> usize {
        self.read().iter().filter(|e| e.cert == cert && !e.ready).count()
    }

    /// Publishes the record of `identifier` (`example.com`, or `*.example.com`) for the certificate
    /// `cert`, and gives its number. A name and its wildcard have two records at the same name: the
    /// second is added beside the first, since the CA accepts a TXT RRset with either value.
    pub(crate) fn insert(&self, cert: &str, identifier: &str, key_authorization: &str) -> Result<u64, crate::error::Error> {
        let (domain, wildcard) = match identifier.strip_prefix("*.") {
            Some(rest) => (rest, true),
            None => (identifier, false),
        };
        let mut list = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if list.len() >= MAX_ENTRIES {
            return Err(crate::error::Error::Failed("too many DNS challenges waiting".into()));
        }
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        list.push(Entry {
            id,
            cert: cert.to_string(),
            domain: domain.to_string(),
            record: record_name(domain),
            value: txt_value(key_authorization),
            ready: false,
            wildcard,
        });
        Ok(id)
    }

    /// Whether the record `id` has been marked. One that is not here has not.
    pub(crate) fn is_ready(&self, id: u64) -> bool {
        self.read().iter().any(|e| e.id == id && e.ready)
    }

    /// Withdraws the record `id`, and no other of its name.
    pub(crate) fn remove(&self, id: u64) {
        self.inner.write().unwrap_or_else(|e| e.into_inner()).retain(|e| e.id != id);
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, Vec<Entry>> {
        self.inner.read().unwrap_or_else(|e| e.into_inner())
    }
}

/// `_acme-challenge.<domain>`, with a leading `*.` taken off.
pub(crate) fn record_name(domain: &str) -> String {
    format!("_acme-challenge.{}", domain.strip_prefix("*.").unwrap_or(domain))
}

/// The TXT value for a key authorization: base64url(SHA-256(key authorization)), RFC 8555 8.4.
pub(crate) fn txt_value(key_authorization: &str) -> String {
    b64(digest(&SHA256, key_authorization.as_bytes()).as_ref())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_name_drops_the_wildcard() {
        assert_eq!(record_name("example.com"), "_acme-challenge.example.com");
        assert_eq!(record_name("*.example.com"), "_acme-challenge.example.com");
    }

    #[test]
    fn txt_value_is_the_digest_of_the_key_authorization() {
        // RFC 8555 section 8.4 does not give a vector; this is the digest of the same string.
        let v = txt_value("token.thumb");
        assert_eq!(v.len(), 43, "base64url of 32 bytes without padding");
        assert!(v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
        assert_eq!(v, txt_value("token.thumb"));
        assert_ne!(v, txt_value("token.other"));
    }

    #[test]
    fn a_domain_is_waiting_until_its_readiness_is_set() {
        let store = DnsChallenges::new();
        let id = store.insert("a.pem", "example.com", "k1").unwrap();
        assert!(!store.is_ready(id));
        assert!(store.set_ready("example.com"));
        assert!(store.is_ready(id));
        assert!(!store.set_ready("other.example"), "nothing waits for it");
        assert_eq!(store.entries()[0].record, "_acme-challenge.example.com");
        store.remove(id);
        assert!(store.entries().is_empty());
        assert!(!store.is_ready(id), "a record that is gone is not ready");
    }

    #[test]
    fn a_name_and_its_wildcard_have_two_records_and_both_wait() {
        let store = DnsChallenges::new();
        let name = store.insert("a.pem", "example.com", "k1").unwrap();
        let wildcard = store.insert("a.pem", "*.example.com", "k2").unwrap();
        let e = store.entries();
        assert_eq!(e.len(), 2);
        assert_eq!(e[0].record, e[1].record);
        assert_ne!(e[0].value, e[1].value);
        // Each identifier is acknowledged on its own, and for its certificate.
        assert!(!store.set_ready_identifier("b.pem", "*.example.com"));
        assert!(store.set_ready_identifier("a.pem", "*.example.com"));
        assert!(!store.is_ready(name) && store.is_ready(wildcard));
        assert_eq!((store.waiting("a.pem"), store.waiting("b.pem")), (1, 0));
        assert!(store.set_ready_identifier("a.pem", "example.com"));
        assert!(store.is_ready(name));
        assert_eq!(store.waiting("a.pem"), 0);
        assert!(!store.set_ready_identifier("a.pem", "other.example"));
        store.remove(name);
        assert_eq!(store.entries().len(), 1);
    }
}
