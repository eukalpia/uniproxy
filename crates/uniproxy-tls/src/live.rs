//! The TLS configuration of a listener that a commit of a CA or CRL file replaces. A handshake
//! reads its configuration once, when it starts; a commit swaps in the one built from the files
//! as they are now, so a handshake sees the old configuration or the new one, never a mixture.

use std::sync::{Arc, RwLock};

use rustls::ServerConfig;

/// A configuration that the listener's handshakes read and a commit replaces.
#[derive(Clone)]
pub struct LiveConfig(Arc<RwLock<Arc<ServerConfig>>>);

impl LiveConfig {
    pub(crate) fn new(cfg: Arc<ServerConfig>) -> LiveConfig {
        LiveConfig(Arc::new(RwLock::new(cfg)))
    }

    pub(crate) fn set(&self, cfg: Arc<ServerConfig>) {
        *self.0.write().unwrap_or_else(|p| p.into_inner()) = cfg;
    }

    /// The configuration for a handshake that starts now.
    pub fn get(&self) -> Arc<ServerConfig> {
        self.0.read().unwrap_or_else(|p| p.into_inner()).clone()
    }
}

/// What a listener hands to its handshakes: a configuration that does not change, or one that a
/// commit replaces.
#[derive(Clone)]
pub enum ListenerTls {
    Fixed(Arc<ServerConfig>),
    Live(LiveConfig),
}

impl ListenerTls {
    /// The configuration for a handshake that starts now.
    pub fn get(&self) -> Arc<ServerConfig> {
        match self {
            ListenerTls::Fixed(cfg) => cfg.clone(),
            ListenerTls::Live(live) => live.get(),
        }
    }
}
