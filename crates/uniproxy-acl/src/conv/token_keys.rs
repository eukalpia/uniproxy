//! The certificates and public keys that tokens are checked with, by name (`jwt_verify_cert`, the option `jwt` of a
//! certificate, `show|add|del ssl jwt`). Files are read when the configuration is loaded and never later: what the
//! runtime API brings is in the memory of the process already.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, PoisonError, RwLock};

use super::jwt_key::{self, PublicKey};

/// One of them, as a rule holds it: what the runtime API does with it, the next token sees.
#[derive(Debug)]
pub struct TokenKey(RwLock<State>);

#[derive(Debug, Clone)]
struct State {
    key: Arc<PublicKey>,
    /// Off after `del ssl jwt`: no token is good with it.
    on: bool,
    /// The operator has said that it is for tokens, so a name that comes with a request may choose it. The file that a
    /// rule names for itself is for that rule only.
    by_name: bool,
}

impl TokenKey {
    fn state(&self) -> State {
        self.0.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    fn change(&self, how: impl FnOnce(&mut State)) {
        how(&mut self.0.write().unwrap_or_else(PoisonError::into_inner));
    }

    /// The key, unless it was taken away.
    pub(super) fn key(&self) -> Option<Arc<PublicKey>> {
        let state = self.state();
        state.on.then_some(state.key)
    }
}

/// Why a name gives no key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Missing {
    /// No certificate for tokens has the name.
    Unknown,
    /// It has been taken away (`del ssl jwt`).
    TakenAway,
}

/// All of a configuration.
#[derive(Debug, Default)]
pub struct TokenKeys(RwLock<BTreeMap<String, Arc<TokenKey>>>);

impl TokenKeys {
    fn get(&self, name: &str) -> Option<Arc<TokenKey>> {
        self.0.read().unwrap_or_else(PoisonError::into_inner).get(name).cloned()
    }

    /// `name` has `key` from now on, wherever it is used.
    fn put(&self, name: &str, key: PublicKey, by_name: bool) -> Arc<TokenKey> {
        let mut all = self.0.write().unwrap_or_else(PoisonError::into_inner);
        let key = Arc::new(key);
        match all.get(name) {
            Some(known) => {
                known.change(|state| *state = State { key, on: true, by_name: by_name || state.by_name });
                known.clone()
            }
            None => {
                let new = Arc::new(TokenKey(RwLock::new(State { key, on: true, by_name })));
                all.insert(name.to_owned(), new.clone());
                new
            }
        }
    }

    /// What a rule names itself: a name of the configuration, or a file, which is read once.
    pub(super) fn open(&self, name: &str, dir: Option<&Path>, no_file_reads: bool) -> Result<Arc<TokenKey>, String> {
        if let Some(known) = self.get(name) {
            return Ok(known);
        }
        if no_file_reads {
            return Err(format!("reading key file '{name}' from disk is not allowed here"));
        }
        Ok(self.put(name, jwt_key::read(&dir.map_or_else(|| name.into(), |dir| dir.join(name)))?, false))
    }

    /// What a request names.
    pub(super) fn find(&self, name: &[u8]) -> Result<Arc<PublicKey>, Missing> {
        let known = std::str::from_utf8(name).ok().and_then(|name| self.get(name)).ok_or(Missing::Unknown)?;
        match known.state() {
            State { by_name: false, .. } => Err(Missing::Unknown),
            State { on: false, .. } => Err(Missing::TakenAway),
            State { key, .. } => Ok(key),
        }
    }

    /// The configuration says that the certificate or public key in the file `path` is for tokens, and is called `name`.
    pub fn load(&self, name: &str, path: &Path) -> Result<(), String> {
        if super::is_var_name(name) {
            return Err("this is how a variable is called: give it another name".into());
        }
        self.put(name, jwt_key::read(path)?, true);
        Ok(())
    }

    /// The certificate `der` is for tokens under `name` (`add ssl jwt`, `jwt on` in a crt-list).
    pub fn add(&self, name: &str, der: &[u8]) -> Result<(), String> {
        self.put(name, jwt_key::of_certificate(der)?, true);
        Ok(())
    }

    /// Takes `name` away, or gives it back with the key that it had. `false`: there is none of this name.
    pub fn switch(&self, name: &str, on: bool) -> bool {
        let Some(known) = self.get(name) else { return false };
        known.change(|state| state.on = on);
        true
    }

    /// The file `name` has a new certificate, `der`. One that was taken away stays away, and one whose new key is no key
    /// for tokens is taken away.
    pub fn renew(&self, name: &str, der: &[u8]) -> Result<(), String> {
        let Some(known) = self.get(name) else { return Ok(()) };
        match jwt_key::of_certificate(der) {
            Ok(key) => known.change(|state| state.key = Arc::new(key)),
            Err(e) => {
                known.change(|state| state.on = false);
                return Err(e);
            }
        }
        Ok(())
    }

    /// Those that tokens are checked with now, in the order of their names.
    pub fn names(&self) -> Vec<String> {
        let all = self.0.read().unwrap_or_else(PoisonError::into_inner);
        all.iter().filter(|(_, known)| known.state().on).map(|(name, _)| name.clone()).collect()
    }
}
