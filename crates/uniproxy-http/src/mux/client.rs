//! A client's connection as all of its requests see it, and how long it may rest.

use std::cell::Cell;
use std::rc::{Rc, Weak};
use std::time::{Duration, Instant};

use uniproxy_core::sessions::{Manners, OpenRequest};
use uniproxy_rt::{self as rt, JoinHandle};

use crate::client_conn::ClientConn;
use crate::service::Worker;

/// The client of a connection with many requests.
pub(crate) struct Client {
    pub w: Rc<Worker>,
    pub conn: Rc<ClientConn>,
    /// The number of the server this connection used last (`prefer_last_server`).
    pub last_server: Cell<Option<u64>>,
    /// When the last request came.
    pub last_request: Cell<Option<Instant>>,
    /// How many glitches the stick tables have heard of.
    glitches: Cell<u32>,
}

impl Client {
    pub fn new(w: Rc<Worker>, conn: ClientConn) -> Client {
        Client { w, conn: Rc::new(conn), last_server: Cell::new(None), last_request: Cell::new(None), glitches: Cell::new(0) }
    }

    /// The client has gone `all` times against its protocol so far: what the connection tracks
    /// counts those that are new.
    pub fn heard_glitches(&self, all: u32) {
        let new = all.saturating_sub(self.glitches.replace(all));
        if let (Some(stick), 1..) = (&self.conn.stick, new) {
            stick.glitches(new);
        }
    }
}

/// A connection as its timers see it.
pub(crate) trait Held {
    fn client(&self) -> &Client;
    fn is_over(&self) -> bool;
    fn open_streams(&self) -> usize;
    /// The requests that are being served, the one that has just ended included.
    fn served(&self) -> usize;
    /// The requests that are being served, for `show quic`.
    fn requests(&self) -> Vec<OpenRequest> {
        Vec::new()
    }
    /// How often the client has gone against the protocol.
    fn glitches(&self) -> u32;
    /// When something came from the client.
    fn last_heard(&self) -> Instant;
    /// How long until [`tick`](Self::tick).
    fn next_tick(&self) -> Duration {
        Duration::from_millis(500)
    }

    /// The timers of the protocol. False: the client has broken it.
    fn tick(&self) -> bool;
    /// The client hears that no more requests are taken. Those that are here are finished.
    /// Called again at every tick.
    fn go_away(&self);
    /// Ends the connection. The client hears which of its requests was the last.
    fn finish(&self);
}

/// Watches over a connection until it ends: its protocol's timers, the longest time without a
/// request, the graceful stop. When others need its place, it ends while it rests.
pub(crate) fn attend<H: Held + 'static>(held: &Rc<H>) -> JoinHandle {
    held.client().conn.session.speaks(Many(Rc::downgrade(held)));
    let held = held.clone();
    rt::spawn(async move { watch(&*held).await })
}

/// The connection for its session, which it outlives sometimes.
struct Many<H>(Weak<H>);

impl<H: Held> Manners for Many<H> {
    fn leave(&self) {
        if let Some(held) = self.0.upgrade() {
            held.finish();
        }
    }

    fn glitches(&self) -> u32 {
        self.0.upgrade().map_or(0, |held| held.glitches())
    }

    fn streams(&self) -> usize {
        self.0.upgrade().map_or(0, |held| held.served())
    }

    fn requests(&self) -> Vec<OpenRequest> {
        self.0.upgrade().map_or_else(Vec::new, |held| held.requests())
    }
}

async fn watch(held: &impl Held) {
    let Client { w, conn, .. } = held.client();
    let opts = &w.svc.opts;
    let mut without_streams = None;
    while !held.is_over() {
        rt::sleep(held.next_tick()).await;
        let sound = held.tick();
        let unused = held.open_streams() == 0;
        let rested = if unused {
            let since = held.last_heard().max(*without_streams.get_or_insert_with(rt::now));
            conn.session.rests(since); // until the next request counts itself
            rt::now().saturating_duration_since(since)
        } else {
            without_streams = None;
            Duration::ZERO
        };
        let stopping = conn.session.stops(opts.close_spread);
        let idle = unused && rested >= opts.keepalive_timeout;
        if !sound || idle || (stopping && unused) {
            return held.finish();
        }
        if stopping {
            held.go_away();
        }
    }
}
