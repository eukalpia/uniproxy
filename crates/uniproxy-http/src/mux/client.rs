//! A client's connection as all of its requests see it, and how long it may rest.

use std::cell::Cell;
use std::rc::Rc;
use std::time::{Duration, Instant};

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
}

impl Client {
    pub fn new(w: Rc<Worker>, conn: ClientConn) -> Client {
        Client { w, conn: Rc::new(conn), last_server: Cell::new(None), last_request: Cell::new(None) }
    }
}

/// A connection as its timers see it.
pub(crate) trait Held {
    fn client(&self) -> &Client;
    fn is_over(&self) -> bool;
    fn open_streams(&self) -> usize;
    /// When something came from the client.
    fn last_heard(&self) -> Instant;
    /// The timers of the protocol. False: the client has broken it.
    fn tick(&self) -> bool;
    /// The client hears that no more requests are taken. Those that are here are finished.
    /// Called again at every tick.
    fn go_away(&self);
    /// Ends the connection. The client hears which of its requests was the last.
    fn finish(&self);
}

const TICK: Duration = Duration::from_millis(500);

/// Watches over a connection until it ends: its protocol's timers, the longest time without a
/// request, the graceful stop. When others need its place, it ends while it rests.
pub(crate) fn attend<H: Held + 'static>(held: &Rc<H>) -> JoinHandle {
    let ends = Rc::downgrade(held);
    held.client().conn.session.on_farewell(move || {
        if let Some(held) = ends.upgrade() {
            held.finish();
        }
    });
    let held = held.clone();
    rt::spawn(async move { watch(&*held).await })
}

async fn watch(held: &impl Held) {
    let Client { w, conn, .. } = held.client();
    let opts = &w.svc.opts;
    let mut without_streams = None;
    while !held.is_over() {
        rt::sleep(TICK).await;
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
