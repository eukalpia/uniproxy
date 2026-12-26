//! HTTP/2 connections to servers. The requests of one thread share them: many streams, few
//! connections.
//!
//! A slow reader must not hold the others up. Every stream has its own window, and the
//! connection's is their sum ([`Settings::client`]), so the bytes that wait for one client never
//! use up what another needs.

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::future::poll_fn;
use std::io;
use std::rc::Rc;
use std::task::{Poll, Waker};
use std::time::{Duration, Instant};

use uniproxy_core::announce::Announce;
use uniproxy_core::lb::Server;
use uniproxy_core::upstream::{self, Upstream};
use uniproxy_h2conn::{Connection, ErrorCode, Fields};
use uniproxy_rt as rt;

use super::call::{Call, Reply};
use super::link::{End, Link, Side};
use crate::mux::Inbox;
use crate::pool::Key;

/// Our side of a connection to a server.
pub(super) struct Origin {
    pub io: Rc<Upstream>,
    /// Streams promised to requests that have not opened them yet.
    promised: Cell<usize>,
    /// It takes no more requests.
    retired: Cell<bool>,
    /// It ends with the last of its requests: it was made for one only, or has got all that it may carry.
    alone: Cell<bool>,
    /// Requests that it was promised to so far (`max_reuse`).
    carried: Cell<u32>,
    /// How long it stays without a request.
    max_idle: Duration,
    last_used: Cell<Instant>,
    /// The fields that a trailer may have (`limits.max_header_fields`).
    pub max_fields: usize,
    /// Opens with the server's SETTINGS, or with the end of the connection.
    settled: Gate,
}

impl Origin {
    /// A stream for one more request of `server`.
    fn promise(&self, server: &Server) {
        self.promised.set(self.promised.get() + 1);
        self.carried.set(self.carried.get().saturating_add(1));
        if !self.may_carry(server) {
            self.retired.set(true);
            self.alone.set(true);
        }
    }

    /// Whether `server` takes one more request on it.
    fn may_carry(&self, server: &Server) -> bool {
        server.max_reuse().is_none_or(|again| self.carried.get() <= again)
    }

    /// A promised stream has been opened, or is not needed.
    pub fn redeem(&self) {
        self.promised.set(self.promised.get() - 1);
        self.last_used.set(rt::now());
    }
}

impl Side for Origin {
    type Stream = Reply;

    fn inbox(stream: &Reply) -> &Inbox {
        &stream.inbox
    }

    fn head(link: &Rc<Link<Self>>, id: u32, headers: Fields, end: bool) {
        let Some(reply) = link.stream(id) else { return };
        reply.heads.borrow_mut().push_back((headers, end));
        if end {
            reply.inbox.end();
        }
        reply.inbox.arrived.notify();
    }

    fn ended(stream: &Reply, why: End) {
        stream.end(why);
    }

    fn going_away(&self) {
        self.retired.set(true);
    }

    fn heard(link: &Link<Self>) {
        if !link.side.settled.done.get() && link.conn.borrow().takes_connect_protocol().is_some() {
            link.side.settled.open();
        }
    }
}

/// Whether the server of `link` takes a WebSocket as a stream. `None`: it does not say, within
/// `limit`.
pub(super) async fn takes_websocket(link: &Link<Origin>, limit: Duration) -> Option<bool> {
    let _ = rt::timeout(limit, link.side.settled.wait()).await;
    link.conn.borrow().takes_connect_protocol()
}

/// A request has left `link`. If it was the last one, the connection rests, and another one may be made
/// in its place.
pub(super) fn left(link: &Link<Origin>) {
    // Idle time counts from the end of the last request, not from the last one's start.
    link.side.last_used.set(rt::now());
    if nobody_uses(link) {
        link.side.io.rest();
        if link.side.alone.get() {
            retire(link);
            link.stop();
        }
    }
}

/// No request has a stream on `link`, or will have one. (A stream may have ended long before its request:
/// the client is still being given what has come on it.)
fn nobody_uses(link: &Link<Origin>) -> bool {
    link.served() == 0 && link.side.promised.get() == 0
}

/// Takes no more requests on `link`; those on their way go on.
pub(super) fn retire(link: &Link<Origin>) {
    link.side.retired.set(true);
    link.conn.borrow_mut().go_away(ErrorCode::NO_ERROR);
    link.flush_soon();
}

/// Something that several requests wait for: that one of them has connected, for example.
#[derive(Default)]
struct Gate {
    done: Cell<bool>,
    failed: Cell<bool>,
    /// Requests that have come to wait.
    guests: Cell<u32>,
    waiting: RefCell<Vec<Waker>>,
}

impl Gate {
    fn open(&self) {
        self.done.set(true);
        for w in self.waiting.take() {
            w.wake();
        }
    }

    async fn wait(&self) {
        poll_fn(|cx| {
            if self.done.get() {
                return Poll::Ready(());
            }
            let mut waiting = self.waiting.borrow_mut();
            if !waiting.iter().any(|w| w.will_wake(cx.waker())) {
                waiting.push(cx.waker().clone());
            }
            Poll::Pending
        })
        .await
    }
}

/// Opens the gate of `key` when the attempt is over, also when its request is given up.
struct Opening<'a> {
    of: &'a Sessions,
    key: &'a Shared,
    gate: Rc<Gate>,
}

impl Drop for Opening<'_> {
    fn drop(&mut self) {
        let mut opening = self.of.opening.borrow_mut();
        if opening.get(self.key).is_some_and(|last| Rc::ptr_eq(last, &self.gate)) {
            opening.remove(self.key);
        }
        self.gate.open();
    }
}

/// What an attempt to reach a server gave.
pub(crate) enum Opened {
    /// A stream on a connection that is new, or was there already.
    Http2 { call: Box<Call>, reused: bool },
    /// The server chose HTTP/1.1.
    Http1(Upstream),
    /// Why, if this request made the attempt; `None` if it waited for another's.
    Failed(Option<io::Error>),
}

impl From<io::Result<Upstream>> for Opened {
    fn from(connected: io::Result<Upstream>) -> Opened {
        match connected {
            Ok(io) => Opened::Http1(io),
            Err(e) => Opened::Failed(Some(e)),
        }
    }
}

/// Requests share a connection to a server if it announced the same client to it, or none.
type Shared = (Key, Option<Announce>);

/// With this many connections open, a new one that announces a client ends with its last
/// request. Otherwise clients that come and go would leave as many open as they like.
const MOST_ANNOUNCED: usize = 1024;

/// How long a server that does not take a WebSocket over HTTP/2 is believed.
const ASK_AGAIN: Duration = Duration::from_secs(60);

/// The HTTP/2 connections of a thread to all servers.
pub(crate) struct Sessions {
    open: RefCell<HashMap<Shared, Vec<Rc<Link<Origin>>>>>,
    opening: RefCell<HashMap<Shared, Rc<Gate>>>,
    /// Servers that chose HTTP/1.1 when they last had the choice.
    http1: RefCell<HashSet<Key>>,
    /// Servers of HTTP/2 that do not take a WebSocket over it, and when they said so.
    no_websocket: RefCell<HashMap<Key, Instant>>,
    /// The settings of our side of each connection to a server (`limits.http2_upstream`).
    client: uniproxy_h2conn::Settings,
}

impl Sessions {
    pub(crate) fn new(client: uniproxy_h2conn::Settings) -> Self {
        Sessions { open: RefCell::default(), opening: RefCell::default(), http1: RefCell::default(), no_websocket: RefCell::default(), client }
    }

    /// A stream on a connection to `server` that is already there and announced `proxy`.
    pub fn join(&self, server: &Server, proxy: Option<Announce>) -> Option<Box<Call>> {
        self.join_key(server, &(Key::of(server, server.addr()), proxy))
    }

    fn join_key(&self, server: &Server, key: &Shared) -> Option<Box<Call>> {
        let open = self.open.borrow();
        let link = open.get(key)?.iter().find(|l| {
            let side = &l.side;
            !side.retired.get() && side.may_carry(server) && !l.is_closed() && side.io.fate().why().is_none() && l.conn.borrow().capacity() > side.promised.get()
        })?;
        link.side.promise(server);
        link.side.io.serve_also(server);
        Some(Box::new(Call::new(link.clone())))
    }

    /// Reaches `server` within `limit`, and announces `proxy` to it. At most one connection to it is being made at a time: a
    /// burst of requests shares the first one, and opens more only as they fill up. `alone`: the request shares none with
    /// others, before or after it.
    pub async fn connect(self: &Rc<Self>, server: &Server, proxy: Option<Announce>, alone: bool, limit: Duration, timing: Timing) -> Opened {
        let key = (Key::of(server, server.addr()), proxy);
        // One that nobody may use again is worth no wait.
        let alone = alone || server.max_reuse() == Some(0);
        let by = rt::now() + limit;
        loop {
            if alone {
                break;
            }
            if let Some(call) = self.join_key(server, &key) {
                return Opened::Http2 { call, reused: true };
            }
            let gate = self.opening.borrow().get(&key).cloned().filter(|_| !self.http1.borrow().contains(&key.0));
            let Some(gate) = gate else { break };
            // It has no place for more than these.
            if server.max_reuse().is_some_and(|again| gate.guests.get() >= again) {
                break;
            }
            gate.guests.set(gate.guests.get().saturating_add(1));
            let left = by.saturating_duration_since(rt::now());
            if rt::timeout(left, gate.wait()).await.is_err() || gate.failed.get() {
                return Opened::Failed(None);
            }
        }
        let opening = (!alone).then(|| {
            let gate = Rc::new(Gate::default());
            self.opening.borrow_mut().insert(key.clone(), gate.clone());
            Opening { of: self, key: &key, gate }
        });
        let io = match upstream::connect_for(server, key.1.clone(), limit).await {
            Ok(io) => io,
            Err(e) => {
                if let Some(opening) = &opening {
                    opening.gate.failed.set(true);
                }
                return Opened::Failed(Some(e));
            }
        };
        // In the clear there is no negotiation: the configuration says so.
        let http2 = io.tls().is_none_or(|t| t.alpn() == Some(b"h2"));
        if !http2 {
            self.http1.borrow_mut().insert(key.0.clone());
            return Opened::Http1(io);
        }
        self.http1.borrow_mut().remove(&key.0);
        let link = self.start((Key::of(server, io.addr), key.1.clone()), io, alone, timing);
        link.side.promise(server);
        Opened::Http2 { call: Box::new(Call::new(link)), reused: false }
    }

    /// Reaches `server` for a WebSocket: a stream of a shared connection if the server takes that
    /// (RFC 8441), or else a connection of HTTP/1.1. `alone`: as for [`connect`](Self::connect).
    pub async fn connect_websocket(self: &Rc<Self>, server: &Server, proxy: Option<Announce>, alone: bool, limit: Duration, timing: Timing) -> Opened {
        let key = (Key::of(server, server.addr()), proxy);
        let refused = self.no_websocket.borrow().get(&key.0).is_some_and(|&at| rt::now() < at + ASK_AGAIN);
        let shared = if alone { None } else { self.join_key(server, &key) };
        let opened = match shared {
            Some(call) => Some(Opened::Http2 { call, reused: true }),
            // A connection only to ask is not worth it each time.
            None if refused => None,
            None => Some(self.connect(server, key.1.clone(), alone, limit, timing).await),
        };
        match opened {
            Some(Opened::Http2 { mut call, reused }) => match call.takes_websocket(limit).await {
                Some(true) => {
                    call.is_websocket();
                    return Opened::Http2 { call, reused };
                }
                Some(false) => {
                    self.no_websocket.borrow_mut().insert(key.0, rt::now());
                }
                None => {} // it may be one of HTTP/1.1 only
            },
            Some(other) => return other,
            None => {}
        }
        upstream::connect_http1(server, key.1, limit).await.into()
    }

    fn start(self: &Rc<Self>, key: Shared, io: Upstream, alone: bool, timing: Timing) -> Rc<Link<Origin>> {
        let io = Rc::new(io);
        let stays = key.1.is_none() || self.open.borrow().len() < MOST_ANNOUNCED;
        let side = Origin {
            io: io.clone(),
            promised: Cell::new(0),
            retired: Cell::new(alone),
            alone: Cell::new(alone),
            carried: Cell::new(0),
            max_idle: if stays { timing.max_idle } else { Duration::ZERO },
            last_used: Cell::new(rt::now()),
            max_fields: self.client.max_header_fields,
            settled: Gate::default(),
        };
        let link = Link::new(Connection::client(self.client.clone()), side, timing.epoch, timing.ping_every);
        if !alone {
            self.open.borrow_mut().entry(key.clone()).or_default().push(link.clone());
        }
        let (all, running) = (self.clone(), link.clone());
        rt::spawn(async move {
            let ticker = rt::spawn(tick(running.clone()));
            running.run(io, rt::buf_pool().get(), timing.write_timeout).await;
            ticker.abort();
            running.side.settled.open();
            let mut open = all.open.borrow_mut();
            if let Some(links) = open.get_mut(&key) {
                links.retain(|l| !Rc::ptr_eq(l, &running));
                if links.is_empty() {
                    open.remove(&key);
                }
            }
        });
        link
    }
}

/// The clocks of a connection.
#[derive(Clone, Copy)]
pub(crate) struct Timing {
    pub epoch: Instant,
    /// How long it stays without a request.
    pub max_idle: Duration,
    /// How long the server may take no bytes at all.
    pub write_timeout: Duration,
    /// `idle_ping`
    pub ping_every: Option<Duration>,
}

/// The timers of a connection, and the end of one that nobody uses.
async fn tick(link: Rc<Link<Origin>>) {
    while !link.is_closed() {
        rt::sleep(link.next_tick()).await;
        let failed = !link.tick();
        let side = &link.side;
        let unused = nobody_uses(&link);
        let idle = rt::now().saturating_duration_since(side.last_used.get()) >= side.max_idle;
        let ends = unused && (idle || side.retired.get() || rt::shutdown_requested());
        if ends {
            retire(&link);
        }
        link.flush_soon();
        if failed || ends {
            link.stop();
            return;
        }
    }
}
