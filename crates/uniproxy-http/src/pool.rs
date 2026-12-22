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
    /// Connections to `s` at `addr`: not always where the server is now.
    pub fn of(s: &Server, addr: SocketAddr) -> Key {
        Key { addr, tls: s.tls.as_ref().map(|t| (Arc::as_ptr(&t.config) as usize, t.name.clone())) }
    }
}

/// How long a connection to a server is kept without a request, unless the route says
/// otherwise (`pool_purge_delay`).
pub(crate) const MAX_AGE: Duration = Duration::from_secs(30);

pub struct IdlePool {
    conns: RefCell<HashMap<Key, VecDeque<Idle>>>,
    max_idle_per_server: usize,
}

struct Idle {
    conn: Upstream,
    /// It is not used after this moment.
    until: Instant,
}

/// What a route says about its idle connections.
#[derive(Clone, Copy)]
pub(crate) struct Keep {
    /// How many (`pool_max_conn`). `None`: this pool's default; `Some(0)` keeps nothing.
    pub most: Option<usize>,
    /// For how long (`pool_purge_delay`).
    pub age: Duration,
}

impl IdlePool {
    pub fn new(max_idle_per_server: usize) -> IdlePool {
        IdlePool { conns: RefCell::default(), max_idle_per_server }
    }

    /// Most recently used idle connection to `server`. `checked`: only one the server has not
    /// closed, as far as this side can tell (one system call); needed when the request cannot
    /// be sent again.
    pub fn take(&self, server: &Server, now: Instant, checked: bool) -> Option<Upstream> {
        let mut map = self.conns.borrow_mut();
        let list = map.get_mut(&Key::of(server, server.addr()))?;
        while let Some(Idle { conn, until }) = list.pop_back() {
            // Dropping closes the connection: too old (the server has probably closed it
            // already), or closed, or holding bytes that belong to no response of ours.
            if now < until && (!checked || conn.tcp().is_quiet()) {
                return Some(conn);
            }
        }
        None
    }

    /// Returns a connection that finished a response cleanly and may be reused.
    pub fn put(&self, server: &Server, conn: Upstream, now: Instant, keep: Keep) {
        let most = keep.most.unwrap_or(self.max_idle_per_server);
        if most == 0 {
            return; // dropped: the connection closes
        }
        let mut map = self.conns.borrow_mut();
        let list = map.entry(Key::of(server, conn.addr)).or_default();
        if list.len() >= most {
            list.pop_front(); // drop the oldest
        }
        list.push_back(Idle { conn, until: now + keep.age });
    }

    /// Closes the connections that are too old. Nobody asks for one to a server that gets no
    /// requests any more, or that has moved to another address.
    pub fn sweep(&self, now: Instant) {
        self.conns.borrow_mut().retain(|_, list| {
            list.retain(|c| now < c.until);
            !list.is_empty()
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uniproxy_core::lb::{Addrs, Algo, Pool, ServerSpec};
    use uniproxy_core::upstream::connect;
    use uniproxy_rt as rt;

    /// A server that moved gets no requests on its old connections, and they do not stay open.
    #[test]
    fn connections_to_an_old_address_are_neither_used_nor_kept() {
        rt::block_on(async {
            let listeners = [(); 2].map(|()| rt::TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap());
            let [old, new] = [0, 1].map(|i| listeners[i].local_addr().unwrap());
            let spec = ServerSpec::new(Addrs { name: "app:80".into(), list: vec![old] });
            let pool = Pool::with_limits(vec![spec], Algo::RoundRobin);
            let server = &pool.servers()[0];
            let idle = IdlePool::new(8);
            let (now, second) = (rt::now(), Duration::from_secs(1));
            let keep = |age| Keep { most: None, age };
            let connection = async || connect(server, second).await.unwrap();

            idle.put(server, connection().await, now, keep(second));
            let late = connection().await;
            server.move_to(vec![new]);
            idle.put(server, late, now, keep(second * 3));
            assert!(idle.take(server, now, false).is_none());

            idle.put(server, connection().await, now, keep(second * 3));
            let held = || idle.conns.borrow().values().map(VecDeque::len).collect::<Vec<_>>();
            idle.sweep(now + second);
            assert_eq!(held().iter().sum::<usize>(), 2);
            assert_eq!(idle.take(server, now + second, false).map(|c| c.addr), Some(new));
            idle.sweep(now + second * 3);
            assert!(held().is_empty());
        });
    }
}
