//! What the TLS configurations of crt-list groups use: the list that a listener's handshakes read
//! (and a runtime change replaces), the resolver of one group, and the router that picks the
//! configuration of a handshake by its SNI.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};

use rustls::ServerConfig;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;

use crate::crt_list::{Choice, CrtList};
use crate::live::ListenerTls;

/// The lines of a listener as the handshakes read them. A change builds a new [`CrtList`] and
/// replaces this one; a handshake that started before keeps the list it read.
pub struct CrtShared {
    list: RwLock<Arc<CrtList>>,
    /// Whether some line asks clients for a certificate. A request checks this first and takes the
    /// lock only when it is set.
    asks: AtomicBool,
}

impl CrtShared {
    pub fn new(list: CrtList) -> Arc<CrtShared> {
        let asks = AtomicBool::new(list.asks_client_cert());
        Arc::new(CrtShared { list: RwLock::new(Arc::new(list)), asks })
    }

    /// Whether the list has no line.
    pub fn is_empty(&self) -> bool {
        self.current().len() == 0
    }

    /// Whether some line asks clients for a certificate.
    pub fn asks_client_cert(&self) -> bool {
        self.asks.load(Ordering::Acquire)
    }

    /// The list for a handshake or a request that starts now.
    pub fn current(&self) -> Arc<CrtList> {
        self.list.read().unwrap_or_else(|p| p.into_inner()).clone()
    }

    /// Replaces the list: handshakes that start from now on use `list`. The flag is set before the
    /// list is published and cleared after it, so a reader that sees no asking line sees none in the
    /// list either.
    pub fn replace(&self, list: CrtList) {
        let asks = list.asks_client_cert();
        if asks {
            self.asks.store(true, Ordering::Release);
        }
        *self.list.write().unwrap_or_else(|p| p.into_inner()) = Arc::new(list);
        if !asks {
            self.asks.store(false, Ordering::Release);
        }
    }
}

/// The certificates of one group. Group 0, the listener's own, also serves the store.
pub struct CrtResolver {
    shared: Arc<CrtShared>,
    group: usize,
}

impl CrtResolver {
    pub fn new(shared: Arc<CrtShared>, group: usize) -> CrtResolver {
        CrtResolver { shared, group }
    }
}

impl std::fmt::Debug for CrtResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CrtResolver").field("group", &self.group).finish()
    }
}

impl ResolvesServerCert for CrtResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let found = self.shared.current().key(self.group, client_hello.server_name(), client_hello.signature_schemes());
        let (key, name) = found.unzip();
        crate::presented::chosen(&key, name.flatten());
        key
    }
}

/// The configurations of the groups of a listener, from group 1 on. Group 0 is the listener's own
/// configuration, which the router never claims, so it is not kept here. A runtime change adds
/// groups at the end; a group keeps its number.
pub struct CrtRouter {
    shared: Arc<CrtShared>,
    /// `groups[g - 1]` is the configuration of group `g`.
    groups: RwLock<Vec<ListenerTls>>,
}

impl CrtRouter {
    /// `groups[g - 1]` is the configuration of group `g`, for `g` from 1.
    pub fn new(shared: Arc<CrtShared>, groups: Vec<ListenerTls>) -> CrtRouter {
        CrtRouter { shared, groups: RwLock::new(groups) }
    }

    /// The group and configuration for a handshake that asks for `sni`, when a line of another group
    /// takes it; `None` when the listener's own configuration does.
    pub fn claim(&self, sni: Option<&str>) -> Option<(usize, Arc<ServerConfig>)> {
        let group = self.shared.current().choice(sni).group;
        if group == 0 {
            return None;
        }
        let groups = self.groups.read().unwrap_or_else(|p| p.into_inner());
        groups.get(group - 1).map(|g| (group, g.get()))
    }

    /// Adds the configuration of a new group, and returns its number. Call it before the list that
    /// names the group is replaced.
    pub fn push_group(&self, cfg: ListenerTls) -> usize {
        let mut groups = self.groups.write().unwrap_or_else(|p| p.into_inner());
        groups.push(cfg);
        groups.len()
    }

    /// What the winning line for `host` asks of a client: its group and its client certificate rule.
    pub fn choice_for(&self, host: &str) -> Choice {
        self.shared.current().choice(Some(host))
    }

    /// How many groups beyond the listener's own there are.
    pub fn groups(&self) -> usize {
        self.groups.read().unwrap_or_else(|p| p.into_inner()).len()
    }

    /// The shared list.
    pub fn shared(&self) -> &Arc<CrtShared> {
        &self.shared
    }
}
