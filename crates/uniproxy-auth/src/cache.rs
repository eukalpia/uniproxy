//! The verification cache.
//!
//! Only successful verifications are stored. Each entry is a 256-bit keyed BLAKE3 digest over
//! (user, password, stored hash) with a per-process random key. Plaintext is never stored, and
//! an entry cannot be produced without the process key. The key is random per process, so a
//! dump of the cache is useless elsewhere. The cache is bounded by an LRU. It lives inside one
//! [`Userlist`](crate::Userlist), so replacing the list (a reload) drops it.

use std::num::NonZeroUsize;
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};

use lru::LruCache;

/// Default capacity, in entries.
pub(crate) const DEFAULT_CAPACITY: usize = 1024;

/// Per-process random key. Panics only if the OS cannot supply randomness at all, in which
/// case no secure key is possible.
pub(crate) fn process_key() -> &'static [u8; 32] {
    static KEY: OnceLock<[u8; 32]> = OnceLock::new();
    KEY.get_or_init(|| {
        let mut key = [0u8; 32];
        getrandom::fill(&mut key).expect("OS randomness is required for the auth cache key");
        key
    })
}

/// The cache key for one (user, password, stored hash) triple. Each field is length-prefixed,
/// so different splits of the same bytes give different keys.
pub(crate) fn credential_key(user: &str, password: &[u8], stored: &str) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_keyed(process_key());
    hasher.update(b"uniproxy-auth verify-cache v1");
    for field in [user.as_bytes(), password, stored.as_bytes()] {
        hasher.update(&(field.len() as u64).to_le_bytes());
        hasher.update(field);
    }
    *hasher.finalize().as_bytes()
}

pub(crate) struct VerifyCache {
    entries: Mutex<LruCache<[u8; 32], ()>>,
}

impl VerifyCache {
    pub(crate) fn new(capacity: NonZeroUsize) -> Self {
        Self {
            entries: Mutex::new(LruCache::new(capacity)),
        }
    }

    fn lock(&self) -> MutexGuard<'_, LruCache<[u8; 32], ()>> {
        // The cache holds only digests, so a panic in another thread cannot leave it unsafe.
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Hit test. A hit also marks the entry as most recently used.
    pub(crate) fn contains(&self, key: &[u8; 32]) -> bool {
        self.lock().get(key).is_some()
    }

    pub(crate) fn insert(&self, key: [u8; 32]) {
        self.lock().put(key, ());
    }

    pub(crate) fn len(&self) -> usize {
        self.lock().len()
    }

    pub(crate) fn clear(&self) {
        self.lock().clear();
    }
}
