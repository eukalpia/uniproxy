//! The HTTP-01 challenge store: `token -> key authorization`, shared with the HTTP layer.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use crate::error::Error;

/// Key authorizations for pending HTTP-01 challenges, keyed by token.
///
/// The HTTP listener serves `/.well-known/acme-challenge/<token>` from [`ChallengeStore::get`].
/// Clones share the same map, so the ACME client can publish on one thread while a listener on
/// another thread reads. Access is off the request hot path: the lock is held only for a map
/// lookup.
///
/// Tokens are checked to be base64url. The store is the only place a token becomes part of a
/// URL path, so a `/` or `..` must never get in.
#[derive(Clone, Debug, Default)]
pub struct ChallengeStore {
    /// By token: the key authorization, and how many orders have published it. (Two that run at the same time
    /// for one account may get the same challenge.)
    inner: Arc<RwLock<HashMap<String, (String, usize)>>>,
}

/// Most pending HTTP-01 tokens held at once.
const MAX_CHALLENGES: usize = 1024;

impl ChallengeStore {
    /// An empty store.
    pub fn new() -> ChallengeStore {
        ChallengeStore::default()
    }

    /// The key authorization to serve for `token`, if a challenge for it is pending.
    pub fn get(&self, token: &str) -> Option<String> {
        self.read().get(token).map(|(key_authorization, _)| key_authorization.clone())
    }

    /// Publishes `key_authorization` for `token`, replacing any earlier value.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Config`] if `token` is empty or contains anything outside base64url.
    pub fn insert(&self, token: &str, key_authorization: &str) -> Result<(), Error> {
        let valid = !token.is_empty()
            && token.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if !valid {
            return Err(Error::Config(format!("challenge token is not base64url: {token:?}")));
        }
        let mut map = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if map.len() >= MAX_CHALLENGES && !map.contains_key(token) {
            return Err(Error::Failed("too many HTTP-01 challenges waiting".into()));
        }
        let (value, orders) = map.entry(token.to_string()).or_default();
        if value != key_authorization {
            (*value, *orders) = (key_authorization.to_string(), 0);
        }
        *orders += 1;
        Ok(())
    }

    /// Withdraws the challenge for `token`, which stays while another order has it, too. Missing
    /// tokens are ignored.
    pub fn remove(&self, token: &str) {
        let mut map = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if let Some((_, orders)) = map.get_mut(token) {
            *orders -= 1;
            if *orders == 0 {
                map.remove(token);
            }
        }
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, HashMap<String, (String, usize)>> {
        self.inner.read().unwrap_or_else(|e| e.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn insert_get_remove() {
        let store = ChallengeStore::new();
        assert_eq!(store.get("tok-1"), None);
        store.insert("tok-1", "tok-1.thumb").unwrap();
        assert_eq!(store.get("tok-1").as_deref(), Some("tok-1.thumb"));
        store.insert("tok-1", "tok-1.other").unwrap();
        assert_eq!(store.get("tok-1").as_deref(), Some("tok-1.other"));
        store.remove("tok-1");
        assert_eq!(store.get("tok-1"), None);
        store.remove("never-existed");
    }

    #[test]
    fn a_challenge_of_two_orders_ends_with_the_second() {
        let store = ChallengeStore::new();
        store.insert("tok", "tok.thumb").unwrap();
        store.insert("tok", "tok.thumb").unwrap();
        store.remove("tok");
        assert_eq!(store.get("tok").as_deref(), Some("tok.thumb"));
        store.remove("tok");
        assert_eq!(store.get("tok"), None);
    }

    #[test]
    fn rejects_tokens_that_are_not_base64url() {
        let store = ChallengeStore::new();
        for bad in ["", "a/b", "../etc", "a.b", "a b", "a?x", "tok\n"] {
            assert!(store.insert(bad, "x").is_err(), "accepted {bad:?}");
        }
        assert!(store.insert("AZaz09-_", "x").is_ok());
    }

    #[test]
    fn clones_share_the_map_across_threads() {
        let store = ChallengeStore::new();
        let writer = store.clone();
        std::thread::spawn(move || writer.insert("from-thread", "v").unwrap())
            .join()
            .unwrap();
        assert_eq!(store.get("from-thread").as_deref(), Some("v"));
    }
}
