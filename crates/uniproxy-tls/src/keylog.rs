//! The keys of the TLS sessions, for who has to read a recording of the traffic (`tune.ssl.keylog`, `SSLKEYLOGFILE`).
//! Whoever has them reads all that was said, so nothing is kept unless the operator has asked for it by name.

use std::cell::RefCell;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};

use rustls::KeyLog;

static ON: AtomicBool = AtomicBool::new(false);

/// From now on the configurations that are made keep the keys of their sessions, or do not.
pub fn keep_keys(on: bool) {
    ON.store(on, Relaxed);
}

/// The secrets of a session, by the names that they have in a key log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Secret {
    /// `CLIENT_RANDOM`: the master secret of TLS 1.2.
    Master,
    ClientEarlyTraffic,
    ClientHandshakeTraffic,
    ServerHandshakeTraffic,
    ClientTraffic0,
    ServerTraffic0,
    Exporter,
}

const LABELS: [(&str, Secret); 7] = [
    ("CLIENT_RANDOM", Secret::Master),
    ("CLIENT_EARLY_TRAFFIC_SECRET", Secret::ClientEarlyTraffic),
    ("CLIENT_HANDSHAKE_TRAFFIC_SECRET", Secret::ClientHandshakeTraffic),
    ("SERVER_HANDSHAKE_TRAFFIC_SECRET", Secret::ServerHandshakeTraffic),
    ("CLIENT_TRAFFIC_SECRET_0", Secret::ClientTraffic0),
    ("SERVER_TRAFFIC_SECRET_0", Secret::ServerTraffic0),
    ("EXPORTER_SECRET", Secret::Exporter),
];

/// The keys of one session.
#[derive(Clone, Default)]
pub struct SessionKeys {
    client_random: Vec<u8>,
    secrets: [Vec<u8>; LABELS.len()],
}

// (Not derived: nothing prints them by accident.)
impl fmt::Debug for SessionKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionKeys")
    }
}

impl SessionKeys {
    pub fn client_random(&self) -> &[u8] {
        &self.client_random
    }

    /// `None`: the session has none of this kind.
    pub fn secret(&self, which: Secret) -> Option<&[u8]> {
        Some(self.secrets[which as usize].as_slice()).filter(|secret| !secret.is_empty())
    }
}

thread_local! {
    /// Those of the handshake whose step is running on this thread.
    static CAUGHT: RefCell<Option<Box<SessionKeys>>> = const { RefCell::new(None) };
}

/// Runs a `step` of the handshake that `slot` belongs to: the keys that come up in it are there afterwards.
pub(crate) fn catching<T>(slot: &RefCell<Option<Box<SessionKeys>>>, step: impl FnOnce() -> T) -> T {
    if !ON.load(Relaxed) {
        return step();
    }
    CAUGHT.set(Some(slot.take().unwrap_or_default()));
    let result = step();
    slot.replace(CAUGHT.take());
    result
}

/// Puts what rustls tells of a session where [`catching`] finds it.
#[derive(Debug)]
struct Catcher;

impl KeyLog for Catcher {
    fn log(&self, label: &str, client_random: &[u8], secret: &[u8]) {
        let Some((_, which)) = LABELS.iter().find(|(name, _)| *name == label) else { return };
        CAUGHT.with_borrow_mut(|keys| {
            if let Some(keys) = keys {
                keys.client_random = client_random.to_vec();
                keys.secrets[*which as usize] = secret.to_vec();
            }
        });
    }
}

/// What a configuration that is made now does with the keys of its sessions. `None`: what rustls does by itself, nothing.
pub(crate) fn of_config() -> Option<Arc<dyn KeyLog>> {
    ON.load(Relaxed).then(|| Arc::new(Catcher) as Arc<dyn KeyLog>)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_secret_is_found_under_its_own_label() {
        for (i, (label, which)) in LABELS.iter().enumerate() {
            assert_eq!(*which as usize, i, "{label}");
        }
    }

    #[test]
    fn keys_are_not_printed() {
        let keys = SessionKeys { client_random: vec![0xab; 32], secrets: std::array::from_fn(|_| vec![0xcd; 32]) };
        assert_eq!(format!("{keys:?}"), "SessionKeys");
    }
}
