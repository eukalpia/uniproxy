//! Idle keep-alive connections to servers, per thread.
//!
//! Connections never move between threads, so the pool needs no locks (HAProxy needs
//! the `idle_conns` lock and fd takeover for the same job). The price: each thread keeps
//! its own idle connections, so a server sees up to `threads × max_idle` of them.

use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use uniproxy_core::upstream::Upstream as TcpStream;

pub struct IdlePool {
    conns: RefCell<HashMap<SocketAddr, VecDeque<(TcpStream, Instant)>>>,
    max_idle_per_server: usize,
    max_age: Duration,
}

impl IdlePool {
    pub fn new(max_idle_per_server: usize, max_age: Duration) -> IdlePool {
        IdlePool { conns: RefCell::new(HashMap::new()), max_idle_per_server, max_age }
    }

    /// Most recently used idle connection to `addr` that is not older than `max_age`.
    pub fn take(&self, addr: SocketAddr, now: Instant) -> Option<TcpStream> {
        let mut map = self.conns.borrow_mut();
        let list = map.get_mut(&addr)?;
        while let Some((c, since)) = list.pop_back() {
            if now.duration_since(since) < self.max_age {
                return Some(c);
            }
            // Too old: the server has probably closed it already. Dropping closes it.
        }
        None
    }

    /// Returns a connection that finished a response cleanly and may be reused.
    pub fn put(&self, addr: SocketAddr, conn: TcpStream, now: Instant) {
        let mut map = self.conns.borrow_mut();
        let list = map.entry(addr).or_default();
        if list.len() >= self.max_idle_per_server {
            list.pop_front(); // drop the oldest
        }
        list.push_back((conn, now));
    }
}
