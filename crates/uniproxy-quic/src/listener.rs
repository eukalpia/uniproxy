//! Clients that want to connect: who is let in, and the connections that are ready.

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::time::Duration;

use quinn_proto::{Incoming, ServerConfig};
use uniproxy_io::Sock;
use uniproxy_io::sock::{self, ListenOpts};
use uniproxy_rt::{self as rt, CloseHandle, ThreadCtx};

use crate::connection::{Connection, Lost};
use crate::endpoint::{Inner, Shared, handshake};
use crate::generation::Generation;
use crate::link::Link;
use crate::notify::Notify;
use crate::settings::{Keys, Settings};

/// Listens for all threads of a [`uniproxy_rt::Runtime`]. Cheap to clone.
#[derive(Clone)]
pub struct Listener {
    shared: Arc<Shared>,
    server: Arc<ServerConfig>,
    close: CloseHandle,
}

impl Listener {
    /// Listens at `addr` for `threads` threads. `tls` must know TLS 1.3 and the protocols (ALPN)
    /// that are spoken here.
    pub fn open(
        addr: SocketAddr,
        threads: usize,
        opts: &ListenOpts,
        tls: Arc<rustls::ServerConfig>,
        settings: Settings,
    ) -> io::Result<Listener> {
        Listener::on(sock::udp_open(addr, threads, opts)?, threads, tls, settings, Generation::only())
    }

    /// Listens with sockets that are open already: one for every thread, or fewer, and then the
    /// first receives for all.
    pub fn on(
        socks: Vec<Sock>,
        threads: usize,
        tls: Arc<rustls::ServerConfig>,
        settings: Settings,
        generation: Generation,
    ) -> io::Result<Listener> {
        let keys = Keys::new(generation.secret());
        let server = settings.server(tls, &keys)?;
        let shared = Shared::new(socks, threads, &keys, settings, generation)?;
        Ok(Listener { shared: Arc::new(shared), server, close: CloseHandle::default() })
    }

    /// Tells the processes before this one, if there are some, to leave the sockets to it. They
    /// get what is for their connections from here. To be called when nothing can fail any more,
    /// and the threads start.
    pub fn take_over(&self) {
        self.shared.generation.announce(self.shared.addr);
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.shared.addr
    }

    /// Tells those who [accept](Endpoint::accept) to [end](Endpoint::close) that.
    pub fn close_handle(&self) -> CloseHandle {
        self.close.clone()
    }

    /// The part of the calling thread. Once per thread, inside of the runtime. `admit` decides
    /// about every client that wants to connect.
    pub fn local(&self, ctx: &ThreadCtx, admit: impl Fn(&Attempt) -> Verdict + 'static) -> io::Result<Endpoint> {
        let accepting = Accepting {
            server: self.server.clone(),
            admit: Box::new(admit),
            handshakes: Cell::default(),
            of_all_threads: self.shared.handshakes.clone(),
            per_peer: RefCell::default(),
            ready: RefCell::default(),
            is_ready: Notify::default(),
            is_over: Cell::default(),
            kept: Cell::default(),
        };
        Ok(Endpoint { inner: Inner::start(self.shared.clone(), ctx.index, Some(accepting))? })
    }
}

/// A client that wants to connect.
#[derive(Debug, Clone, Copy)]
pub struct Attempt {
    pub from: SocketAddr,
    /// Our address that it talks to.
    pub to: SocketAddr,
    /// It has shown that it receives what is sent to this address.
    pub proven: bool,
    /// Handshakes of this thread that are under way.
    pub handshakes: usize,
}

/// What becomes of an [`Attempt`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Accept,
    /// The client is asked to show that its address is its own, and may try again then. One that
    /// has done so is accepted.
    Retry,
    /// The client hears that it is refused.
    Refuse,
    /// No answer.
    Ignore,
}

/// A client that was let in, and whose handshake has come to nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failed {
    pub from: SocketAddr,
    /// Our address that it talked to.
    pub to: SocketAddr,
    pub why: Lost,
}

/// After [`Endpoint::close`], the time for the handshakes that have begun.
const LAST_HANDSHAKES: Duration = Duration::from_secs(3);
/// A client that comes just after it gets no answer yet. It asks again within a second or so, and
/// then the process that replaces this one hears it, if there is one.
const UNDECIDED: Duration = Duration::from_millis(200);

/// The part of a [`Listener`] that belongs to one thread. When it is dropped, clients are refused
/// from then on, and the connections that exist go on.
pub struct Endpoint {
    inner: Rc<Inner>,
}

impl Endpoint {
    /// The next client whose handshake is over, one way or the other. `None` after
    /// [`Endpoint::close`], when there will be no more.
    pub async fn accept(&self) -> Option<Result<Connection, Failed>> {
        let accepting = self.accepting();
        loop {
            let next = accepting.ready.borrow_mut().pop_front();
            if next.is_some() {
                return next;
            }
            match self.inner.closed_at() {
                None => accepting.is_ready.wait().await,
                Some(_) if accepting.handshakes.get() == 0 => return None,
                Some(at) => {
                    let left = (at + LAST_HANDSHAKES).saturating_duration_since(rt::now());
                    rt::timeout(left, accepting.is_ready.wait()).await.ok()?;
                }
            }
        }
    }

    /// Lets no more clients in. Those whose handshake has begun still come from
    /// [`Endpoint::accept`]: they do not know that they were too late.
    pub fn close(&self) {
        self.inner.close();
        self.accepting().is_ready.notify();
    }

    fn accepting(&self) -> &Accepting {
        self.inner.accepting.as_ref().expect("made by Listener::local")
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.inner.shared.addr
    }

    /// The connections that this thread still knows, also those that are ending.
    pub fn connections(&self) -> usize {
        self.inner.count.get()
    }
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        self.inner.close();
        self.accepting().is_over.set(true);
        drop(self.accepting().ready.take()); // each of them tells its client
    }
}


/// Canonical peer key for per-address handshake limits: IPv4 address or IPv6 /64 prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum PeerKey {
    V4([u8; 4]),
    V6([u8; 8]),
}

impl PeerKey {
    fn of(ip: IpAddr) -> PeerKey {
        match ip.to_canonical() {
            IpAddr::V4(v4) => PeerKey::V4(v4.octets()),
            IpAddr::V6(v6) => {
                let b = v6.octets();
                PeerKey::V6([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
            }
        }
    }
}

/// Unfinished handshakes of one address (IPv6: one /64). Half of all: that leaves room for the others, and
/// the customers of a carrier, thousands behind one address, do not run into it.
fn per_peer_limit(handshakes: usize) -> usize {
    (handshakes / 2).max(1)
}

pub(crate) struct Accepting {
    pub server: Arc<ServerConfig>,
    admit: Box<dyn Fn(&Attempt) -> Verdict>,
    handshakes: Cell<usize>,
    of_all_threads: Option<Arc<AtomicUsize>>,
    /// Unfinished handshakes per peer address (IPv4) or /64 prefix (IPv6).
    per_peer: RefCell<HashMap<PeerKey, usize>>,
    /// What nobody has taken yet from [`Endpoint::accept`].
    ready: RefCell<VecDeque<Result<Connection, Failed>>>,
    is_ready: Notify,
    /// Nobody will accept them.
    is_over: Cell<bool>,
    /// What is kept in all for clients that wait to be let in.
    pub kept: Cell<usize>,
}

impl Accepting {
    fn verdict(&self, attempt: &Attempt, settings: &Settings) -> Verdict {
        if attempt.handshakes >= settings.handshakes {
            return Verdict::Ignore;
        }
        let key = PeerKey::of(attempt.from.ip());
        if self.per_peer.borrow().get(&key).copied().unwrap_or(0) >= per_peer_limit(settings.handshakes) {
            return Verdict::Ignore;
        }
        match (self.admit)(attempt) {
            Verdict::Accept if attempt.handshakes >= settings.retry_from || self.are_many(settings) => Verdict::Retry,
            verdict => verdict,
        }
    }

    /// Whether all threads together have as many handshakes as [`Settings::retry_from_total`] says.
    fn are_many(&self, settings: &Settings) -> bool {
        self.of_all_threads.as_ref().zip(settings.retry_from_total).is_some_and(|(all, from)| all.load(Relaxed) >= from)
    }

    fn note_handshake(&self, ip: IpAddr) {
        self.of_all_threads.iter().for_each(|all| {
            all.fetch_add(1, Relaxed);
        });
        self.handshakes.set(self.handshakes.get() + 1);
        *self.per_peer.borrow_mut().entry(PeerKey::of(ip)).or_insert(0) += 1;
    }

    fn finish_handshake(&self, ip: IpAddr) {
        self.of_all_threads.iter().for_each(|all| {
            all.fetch_sub(1, Relaxed);
        });
        self.handshakes.set(self.handshakes.get() - 1);
        let key = PeerKey::of(ip);
        let mut per_peer = self.per_peer.borrow_mut();
        if let Some(count) = per_peer.get_mut(&key) {
            *count -= 1;
            if *count == 0 {
                per_peer.remove(&key);
            }
        }
    }
}

impl Inner {
    /// Decides about a client at once, so that it takes no memory before it is let in.
    pub fn decide(self: &Rc<Self>, incoming: Incoming, out: &mut Vec<u8>) {
        let mut quic = self.quic.borrow_mut();
        let Some(accepting) = &self.accepting else { return quic.ignore(incoming) };
        let attempt = Attempt {
            from: incoming.remote_address(),
            to: self.local_addr(incoming.local_ip()),
            proven: incoming.remote_address_validated(),
            handshakes: accepting.handshakes.get() + accepting.ready.borrow().len(),
        };
        let settings = &self.shared.settings;
        let verdict = match self.closed_at() {
            None => accepting.verdict(&attempt, settings),
            Some(at) if self.is_replaced() || rt::now() < at + UNDECIDED => Verdict::Ignore,
            Some(_) => Verdict::Refuse,
        };
        out.clear();
        match verdict {
            Verdict::Retry if !attempt.proven => match quic.retry(incoming, out) {
                Ok(t) => self.answer(&t, out),
                Err(e) => quic.ignore(e.into_incoming()),
            },
            Verdict::Accept | Verdict::Retry => match quic.accept(incoming, rt::now(), out, None) {
                Ok((handle, connection)) => {
                    drop(quic);
                    accepting.note_handshake(attempt.from.ip());
                    rt::spawn(self.clone().let_in(self.add(handle, connection), attempt));
                }
                Err(e) => {
                    if let Some(t) = e.response {
                        self.answer(&t, out);
                    }
                }
            },
            Verdict::Refuse => {
                let t = quic.refuse(incoming, out);
                self.answer(&t, out);
            }
            Verdict::Ignore => quic.ignore(incoming),
        }
    }

    async fn let_in(self: Rc<Self>, link: Rc<Link>, Attempt { from, to, proven, .. }: Attempt) {
        // (Rules look at the address. One that is not proven yet may be that of somebody else.)
        let early = proven && self.shared.settings.early_data.is_some();
        let connected = handshake(link, rt::now() + self.shared.settings.handshake_timeout, early).await;
        let Some(accepting) = &self.accepting else { return };
        accepting.finish_handshake(from.ip());
        if !accepting.is_over.get() {
            let ready = connected.map(|c| c.waiting(from, to)).map_err(|why| Failed { from, to, why });
            accepting.ready.borrow_mut().push_back(ready);
        }
        accepting.is_ready.notify(); // or there is one less to wait for
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    #[test]
    fn peer_key_groups_ipv6_by_64_and_canonicalizes_mapped_ipv4() {
        let v4 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
        let mapped = IpAddr::V6(Ipv4Addr::new(198, 51, 100, 7).to_ipv6_mapped());
        assert_eq!(PeerKey::of(v4), PeerKey::of(mapped));

        let a: IpAddr = Ipv6Addr::new(0x2001, 0x0db8, 0x0001, 0x0002, 0, 0, 0, 1).into();
        let b: IpAddr = Ipv6Addr::new(0x2001, 0x0db8, 0x0001, 0x0002, 0xffff, 0, 0, 9).into();
        let c: IpAddr = Ipv6Addr::new(0x2001, 0x0db8, 0x0001, 0x0003, 0, 0, 0, 1).into();
        assert_eq!(PeerKey::of(a), PeerKey::of(b));
        assert_ne!(PeerKey::of(a), PeerKey::of(c));
    }

    #[test]
    fn per_peer_cap_leaves_slots_for_other_addresses() {
        assert_eq!(per_peer_limit(4), 2);
        assert_eq!(per_peer_limit(1000), 500);
        let mut per_peer: HashMap<PeerKey, usize> = HashMap::new();
        let limit = per_peer_limit(4);
        let peer_a = PeerKey::of(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)));
        let peer_b = PeerKey::of(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2)));
        *per_peer.entry(peer_a).or_insert(0) += 2;
        assert!(per_peer.get(&peer_a).copied().unwrap_or(0) >= limit);
        assert!(per_peer.get(&peer_b).copied().unwrap_or(0) < limit);
    }
}
