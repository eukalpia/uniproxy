//! Idle keep-alive connections to servers, per thread.
//!
//! Connections never move between threads, so the pool needs no locks (HAProxy needs
//! the `idle_conns` lock and fd takeover for the same job). The price: each thread keeps
//! its own idle connections, so a server sees up to `threads × max_idle` of them, unless
//! `pool_max_conn` limits how many all threads keep together.

use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::hash::{BuildHasherDefault, Hasher};
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use uniproxy_addr::Addr;
use uniproxy_core::announce::Announce;
use uniproxy_core::lb::{IdlePlace, Server};
use uniproxy_core::upstream::Upstream;
use uniproxy_core::way::Way;

/// What a connection to a server was opened as. Two routes may name the same address with different
/// settings: a connection made without checking the certificate, for another name or from another
/// address must never carry a request of a route that asked for these.
#[derive(PartialEq, Eq, Hash, Clone)]
pub(crate) struct Key {
    addr: Addr,
    /// The number of the client configuration (one per distinct trust setting) and the verified name.
    tls: Option<(u64, uniproxy_tls::ServerName<'static>)>,
    /// Where it comes from, the options of its socket, and the proxy it goes through.
    way: Option<Arc<Way>>,
    /// The number of the server, if it counts its connections (`strict_max_connections`).
    only: Option<u64>,
}

impl Key {
    /// Connections to `s` at `addr`: not always where the server is now.
    pub fn of(s: &Server, addr: Addr) -> Key {
        let tls = s.tls.as_ref().map(|t| (t.number, t.name.clone()));
        Key { addr, tls, way: s.way().cloned(), only: s.keeps_connections().then(|| s.number()) }
    }
}

/// How long a connection to a server is kept without a request, unless the route says
/// otherwise (`pool_purge_delay`).
pub(crate) const MAX_AGE: Duration = Duration::from_secs(30);

/// Idle connections, the one used last at the end.
type List = Rc<RefCell<VecDeque<Idle>>>;

pub struct IdlePool {
    conns: RefCell<HashMap<Key, List>>,
    /// The same by the number of a server, with the address it had: a request finds its list with that.
    /// (The numbers are ours, so that nobody can choose them badly.)
    known: RefCell<HashMap<u64, (Addr, List), BuildHasherDefault<Spread>>>,
    max_idle_per_server: usize,
}

/// For keys that are numbers in a row.
#[derive(Default)]
struct Spread(u64);

impl Hasher for Spread {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        bytes.iter().for_each(|b| self.write_u64(u64::from(*b)));
    }

    fn write_u64(&mut self, n: u64) {
        // (The table takes its upper and its lower bits.)
        self.0 = (self.0 ^ n).wrapping_mul(0x9e37_79b9_7f4a_7c15).rotate_left(32);
    }
}

struct Idle {
    conn: Upstream,
    /// It is not used after this moment.
    until: Instant,
    /// Its place among those that all threads keep, where their number has a limit.
    place: Option<IdlePlace>,
}

/// What a server or its route says about idle connections.
#[derive(Clone, Copy)]
pub(crate) struct Keep {
    /// How many all threads keep together (`pool_max_conn`). `None`: this pool's default, for each of them.
    pub most: Option<u32>,
    /// For how long (`pool_purge_delay`).
    pub age: Duration,
}

impl IdlePool {
    pub fn new(max_idle_per_server: usize) -> IdlePool {
        IdlePool { conns: RefCell::default(), known: RefCell::default(), max_idle_per_server }
    }

    /// The connections to `server` at `addr`.
    fn list(&self, server: &Server, addr: Addr) -> List {
        if let Some((at, list)) = self.known.borrow().get(&server.number())
            && *at == addr
        {
            return list.clone();
        }
        let list = self.conns.borrow_mut().entry(Key::of(server, addr)).or_default().clone();
        self.known.borrow_mut().insert(server.number(), (addr, list.clone()));
        list
    }

    /// Most recently used idle connection to `server` that announced `proxy`: a connection whose
    /// PROXY header names a client serves that client only. None on which the server has sent
    /// something since, which would be taken for the answer. `checked`: nor has it this moment
    /// (one system call); needed when the request cannot be sent again. One that is kept for a client
    /// ([`Upstream::keep_for`]) is given to `owner` only, and before the others if `own`: the server knows him there.
    pub fn take(&self, server: &Server, now: Instant, checked: bool, (owner, mut own): (Option<u64>, bool), proxy: Option<&Announce>) -> Option<Upstream> {
        let list = self.list(server, server.addr());
        let mut list = list.borrow_mut();
        // Without PROXY headers the last one always fits. With them the clients share a list, and
        // so its limit: a list for each would let their number decide how many stay open.
        let fits = |c: &Idle, own: bool| c.conn.announced.as_ref() == proxy && if own { c.conn.is_own_of(owner) } else { c.conn.may_serve(owner) };
        loop {
            let Some(i) = list.iter().rposition(|c| fits(c, own)) else {
                if !std::mem::take(&mut own) {
                    break;
                }
                continue;
            };
            let Idle { conn, until, .. } = list.remove(i)?;
            // Dropping closes the connection: too old (the server has probably closed it
            // already), or closed, or holding bytes that belong to no response of ours.
            if now < until && conn.fate().why().is_none() && conn.is_quiet(checked) {
                // It may have been opened for another route's server at the same address.
                conn.serve(server);
                return Some(conn);
            }
        }
        None
    }

    /// Returns a connection that finished a response cleanly and may be reused. A connection that
    /// has carried the server's `max-reuse` requests is closed instead.
    pub fn put(&self, server: &Server, conn: Upstream, now: Instant, keep: Keep) {
        let ended = conn.count_ended_request();
        if server.max_reuse().is_some_and(|max| ended > max) {
            return;
        }
        // (Dropped where this returns: the connection closes.)
        if keep.most == Some(0) || !conn.is_of_use() || !conn.rest() {
            return;
        }
        let list = self.list(server, conn.addr);
        let mut list = list.borrow_mut();
        let place = match keep.most {
            Some(most) => {
                let place = server.idle.place(most).or_else(|| {
                    // The oldest one of this thread gives its place up. Without one the others have them all.
                    let oldest = list.iter().position(|c| c.place.as_ref().is_some_and(|p| server.idle.has(p)))?;
                    drop(list.remove(oldest));
                    server.idle.place(most)
                });
                if place.is_none() {
                    return;
                }
                place
            }
            None => {
                if list.len() >= self.max_idle_per_server {
                    list.pop_front(); // drop the oldest
                }
                None
            }
        };
        list.push_back(Idle { conn, until: now + keep.age, place });
    }

    /// Closes the connections that are too old. Nobody asks for one to a server that gets no
    /// requests any more, or that has moved to another address.
    pub fn sweep(&self, now: Instant) {
        self.known.borrow_mut().clear();
        self.conns.borrow_mut().retain(|_, list| {
            let mut list = list.borrow_mut();
            list.retain(|c| now < c.until && c.conn.fate().why().is_none());
            !list.is_empty()
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uniproxy_core::announce::Client;
    use uniproxy_core::lb::{Addrs, Algo, Pool, ServerSpec};
    use uniproxy_core::tcp::SendProxy;
    use uniproxy_core::upstream::{connect, connect_for};
    use uniproxy_rt::{self as rt, ConnectOpts};

    const SOMEBODY: (Option<u64>, bool) = (None, false);

    /// `pool_max_conn` is of all threads together: one that finds no place gives up one of its own first.
    #[test]
    fn the_limit_of_idle_connections_is_of_all_threads() {
        rt::block_on(async {
            let l = rt::TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
            let spec = ServerSpec::new(Addrs::named("app:80", vec![l.local_addr().unwrap()]));
            let pool = Pool::with_limits(vec![spec], Algo::RoundRobin);
            let server = &pool.servers()[0];
            // (As two threads have them.)
            let (one, two) = (IdlePool::new(8), IdlePool::new(8));
            let (now, keep) = (rt::now(), Keep { most: Some(2), age: Duration::from_secs(30) });
            let put = async |idle: &IdlePool| idle.put(server, connect(server, Duration::from_secs(1)).await.unwrap(), now, keep);
            let held = |idle: &IdlePool| idle.conns.borrow().values().map(|l| l.borrow().len()).sum::<usize>();
            put(&one).await;
            put(&one).await;
            put(&two).await;
            assert_eq!((held(&one), held(&two)), (2, 0), "all places are taken by the other");
            put(&one).await;
            assert_eq!(held(&one), 2, "the oldest has gone");
            drop(one.take(server, now, false, SOMEBODY, None).unwrap());
            put(&two).await;
            assert_eq!((held(&one), held(&two)), (1, 1), "the place of one that is taken is free");
            one.sweep(now + Duration::from_secs(60));
            put(&two).await;
            assert_eq!((held(&one), held(&two)), (0, 2), "and that of one that is too old");
        });
    }

    /// A server that moved gets no requests on its old connections, and they do not stay open.
    #[test]
    fn connections_to_an_old_address_are_neither_used_nor_kept() {
        rt::block_on(async {
            let listeners = [(); 2].map(|()| rt::TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap());
            let [old, new] = [0, 1].map(|i| listeners[i].local_addr().unwrap());
            let spec = ServerSpec::new(Addrs::named("app:80", vec![old]));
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
            assert!(idle.take(server, now, false, SOMEBODY, None).is_none());

            idle.put(server, connection().await, now, keep(second * 3));
            let held = || idle.conns.borrow().values().map(|l| l.borrow().len()).collect::<Vec<_>>();
            idle.sweep(now + second);
            assert_eq!(held().iter().sum::<usize>(), 2);
            assert_eq!(idle.take(server, now + second, false, SOMEBODY, None).map(|c| c.addr), Some(new.into()));
            idle.sweep(now + second * 3);
            assert!(held().is_empty());
        });
    }

    /// A connection that announced one client's addresses serves that client only.
    #[test]
    fn a_connection_that_announced_a_client_serves_that_client_only() {
        rt::block_on(async {
            let listener = rt::TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
            let addr = listener.local_addr().unwrap();
            let spec = ServerSpec {
                send_proxy: SendProxy::V1.into(),
                ..ServerSpec::new(Addrs::named("app:80", vec![addr]))
            };
            let pool = Pool::with_limits(vec![spec], Algo::RoundRobin);
            let server = &pool.servers()[0];
            let idle = IdlePool::new(8);
            let now = rt::now();
            let keep = Keep { most: None, age: Duration::from_secs(30) };
            let to = |src: &str| server.introduction().announce(Some(Client::new(src.parse().unwrap(), addr.into())), None);
            let (a, b) = (to("10.0.0.1:1000"), to("10.0.0.2:1000"));

            let conn = connect_for(server, a.clone(), Duration::from_secs(1)).await.unwrap();
            assert!(conn.announced.is_some() && conn.announced == a);
            idle.put(server, conn, now, keep);
            assert!(idle.take(server, now, false, SOMEBODY, b.as_ref()).is_none());
            assert!(idle.take(server, now, false, SOMEBODY, None).is_none());
            assert!(idle.take(server, now, false, SOMEBODY, a.as_ref()).is_some());
            assert!(idle.take(server, now, false, SOMEBODY, a.as_ref()).is_none(), "it was the only one");
        });
    }

    /// Two routes may name one server, one of them from an address that the server trusts.
    #[test]
    fn connections_from_different_addresses_do_not_mix() {
        rt::block_on(async {
            let listener = rt::TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
            let addr = listener.local_addr().unwrap();
            let from = |socket: ConnectOpts| {
                let way = Way { socket, socks4: None };
                let spec = ServerSpec { way: Some(Arc::new(way)), ..ServerSpec::new(Addrs::named("app:80", vec![addr])) };
                Pool::with_limits(vec![spec], Algo::RoundRobin)
            };
            let way = || ConnectOpts { source: Some(std::net::SocketAddr::from(([127, 0, 0, 1], 0)).into()), ..ConnectOpts::default() };
            let pools = [from(way()), from(way()), from(ConnectOpts::default())];
            let [trusted, alike, other] = &pools.map(|p| p.servers()[0].clone());
            let (idle, now) = (IdlePool::new(8), rt::now());
            let conn = connect(trusted, Duration::from_secs(1)).await.unwrap();
            idle.put(trusted, conn, now, Keep { most: None, age: Duration::from_secs(30) });
            assert!(idle.take(other, now, false, SOMEBODY, None).is_none());
            assert!(idle.take(alike, now, false, SOMEBODY, None).is_some());
        });
    }

    /// max-reuse: a connection carries the first request and that many more, then it is closed.
    #[test]
    fn max_reuse_closes_a_connection_after_that_many_requests() {
        rt::block_on(async {
            let listener = rt::TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
            let addr = listener.local_addr().unwrap();
            let spec = ServerSpec {
                max_reuse: Some(1),
                ..ServerSpec::new(Addrs::named("app:80", vec![addr]))
            };
            let pool = Pool::with_limits(vec![spec], Algo::RoundRobin);
            let server = &pool.servers()[0];
            let idle = IdlePool::new(8);
            let (now, keep) = (rt::now(), Keep { most: None, age: Duration::from_secs(30) });
            let conn = connect(server, Duration::from_secs(1)).await.unwrap();
            idle.put(server, conn, now, keep);
            let conn = idle.take(server, now, false, SOMEBODY, None).expect("one reuse is allowed");
            idle.put(server, conn, now, keep);
            assert!(idle.take(server, now, false, SOMEBODY, None).is_none(), "no reuse after max-reuse");
        });
    }

    /// The limit is the server's: many clients do not keep more connections open than one.
    #[test]
    fn announced_clients_share_the_limit_of_the_server() {
        rt::block_on(async {
            let listener = rt::TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
            let addr = listener.local_addr().unwrap();
            let spec = ServerSpec {
                send_proxy: SendProxy::V2.into(),
                ..ServerSpec::new(Addrs::named("app:80", vec![addr]))
            };
            let pool = Pool::with_limits(vec![spec], Algo::RoundRobin);
            let server = &pool.servers()[0];
            let (idle, now) = (IdlePool::new(2), rt::now());
            let client = |port| server.introduction().announce(Some(Client::new(Addr::Ip(([10, 0, 0, 1], port).into()), addr.into())), None);
            for port in 1..=4 {
                let conn = connect_for(server, client(port), Duration::from_secs(1)).await.unwrap();
                idle.put(server, conn, now, Keep { most: None, age: Duration::from_secs(30) });
            }
            let kept = |port| idle.take(server, now, false, SOMEBODY, client(port).as_ref()).is_some();
            assert_eq!([1, 2, 3, 4].map(kept), [false, false, true, true]);
        });
    }
}
