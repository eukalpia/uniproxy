//! Idle keep-alive connections to servers, per thread.
//!
//! Connections never move between threads, so the pool needs no locks (HAProxy needs
//! the `idle_conns` lock and fd takeover for the same job). The price: each thread keeps
//! its own idle connections, so a server sees up to `threads × max_idle` of them.

use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use uniproxy_core::lb::Server;
use uniproxy_core::upstream::Upstream;

/// What a connection to a server was opened as. Two routes may name the same address with different
/// TLS settings: a connection made without checking the certificate, or for another name, must
/// never carry a request of a route that asked for the check.
#[derive(PartialEq, Eq, Hash, Clone)]
pub(crate) struct Key {
    addr: SocketAddr,
    /// The client configuration (one per distinct trust setting, alive as long as its servers)
    /// and the verified name.
    tls: Option<(usize, uniproxy_tls::ServerName<'static>)>,
}

impl Key {
    pub fn of(s: &Server) -> Key {
        Key { addr: s.addr, tls: s.tls.as_ref().map(|t| (Arc::as_ptr(&t.config) as usize, t.name.clone())) }
    }
}

/// How long a connection to a server is kept without a request, unless the route says
/// otherwise (`pool_purge_delay`).
pub(crate) const MAX_AGE: Duration = Duration::from_secs(30);

pub struct IdlePool {
    conns: RefCell<HashMap<Key, VecDeque<(Upstream, Instant)>>>,
    max_idle_per_server: usize,
    max_age: Duration,
}

impl IdlePool {
    pub fn new(max_idle_per_server: usize, max_age: Duration) -> IdlePool {
        IdlePool { conns: RefCell::new(HashMap::new()), max_idle_per_server, max_age }
    }

    /// Most recently used idle connection to `server` that is not older than `max_age` (the
    /// route's `pool_purge_delay`, or this pool's default). `checked`: only one the server has
    /// not closed, as far as this side can tell (one system call); needed when the request
    /// cannot be sent again.
    pub fn take(&self, server: &Server, now: Instant, max_age: Option<Duration>, checked: bool) -> Option<Upstream> {
        let max_age = max_age.unwrap_or(self.max_age);
        let mut map = self.conns.borrow_mut();
        let list = map.get_mut(&Key::of(server))?;
        while let Some((c, since)) = list.pop_back() {
            // Dropping closes the connection: too old (the server has probably closed it
            // already), or closed, or holding bytes that belong to no response of ours.
            if now.duration_since(since) < max_age && (!checked || c.tcp().is_quiet()) {
                return Some(c);
            }
        }
        None
    }

    /// Returns a connection that finished a response cleanly and may be reused. `cap` is the
    /// route's `pool_max_conn` (`None`: this pool's default); `Some(0)` keeps nothing.
    pub fn put(&self, server: &Server, conn: Upstream, now: Instant, cap: Option<usize>) {
        let cap = cap.unwrap_or(self.max_idle_per_server);
        if cap == 0 {
            return; // dropped: the connection closes
        }
        let mut map = self.conns.borrow_mut();
        let list = map.entry(Key::of(server)).or_default();
        if list.len() >= cap {
            list.pop_front(); // drop the oldest
        }
        list.push_back((conn, now));
    }
}
