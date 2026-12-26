//! The hot path: per-thread handles that record events with a few plain memory operations.

use std::cell::Cell;
use std::marker::PhantomData;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crate::block::{Block, keep_most};
use crate::hist::{self, bucket_index, duration_us};
use crate::layout::{Layout, be, fe};
use crate::rate;
use crate::registry::{BackendId, FrontendId};
use crate::tally::Tally;

/// The statistics handle of one event-loop thread.
///
/// Created by [`Registry::thread`](crate::Registry::thread). It writes only into
/// the copy of its thread. It is `Send` so it can move into its thread, and `!Sync` so that
/// two threads cannot use one handle at once. Dropping it releases the claim.
pub struct ThreadStats {
    block: Arc<Block>,
    /// Where the copy of the thread begins in it.
    copy: usize,
    thread: usize,
    claim: Arc<AtomicBool>,
    layout: Layout,
    _not_sync: PhantomData<Cell<()>>,
}

impl ThreadStats {
    pub(crate) fn new(block: Arc<Block>, thread: usize, claim: Arc<AtomicBool>, layout: Layout) -> Self {
        Self {
            copy: block.copy_of(thread),
            block,
            thread,
            claim,
            layout,
            _not_sync: PhantomData,
        }
    }

    /// Counters of frontend `id`.
    ///
    /// # Panics
    /// Panics if `id` is not from this registry.
    #[inline]
    pub fn frontend(&self, id: FrontendId) -> FrontendCounters<'_> {
        assert!(
            id.index() < self.layout.frontends,
            "frontend id from another registry"
        );
        FrontendCounters {
            block: &self.block,
            base: self.copy + self.layout.frontend_base(id.index()),
        }
    }

    /// Counters of backend `id`.
    ///
    /// # Panics
    /// Panics if `id` is not from this registry.
    #[inline]
    pub fn backend(&self, id: BackendId) -> BackendCounters<'_> {
        assert!(
            id.index() < self.layout.backends,
            "backend id from another registry"
        );
        BackendCounters {
            block: &self.block,
            base: self.copy + self.layout.backend_base(id.index()),
        }
    }

    /// Counters of a server of the same registry.
    #[inline]
    pub fn server<'a>(&self, tally: &'a Tally) -> BackendCounters<'a> {
        BackendCounters { block: &tally.block, base: tally.block.copy_of(self.thread) }
    }
}

impl Drop for ThreadStats {
    fn drop(&mut self) {
        self.claim.store(false, Ordering::Release);
    }
}

/// Keeps `max` at least the gauge at `gauge`, under the current clear. The gauge is this thread's
/// own (it can be negative when a session ends on another thread), so it counts from zero.
#[inline]
fn raise(block: &Block, gauge: usize, max: usize) {
    keep_most(block, max, (block.read(gauge) as i64).max(0) as u64);
}

/// Index of the HTTP response class for `status`: 0 = 1xx ... 4 = 5xx, 5 = other.
#[inline]
fn response_class(status: u16) -> usize {
    match status / 100 {
        c @ 1..=5 => usize::from(c - 1),
        _ => 5,
    }
}

/// Writes to a frontend's slots. Obtained from [`ThreadStats::frontend`].
#[derive(Clone, Copy)]
pub struct FrontendCounters<'a> {
    block: &'a Block,
    base: usize,
}

impl FrontendCounters<'_> {
    #[inline]
    fn add(&self, slot: usize, n: u64) {
        self.block.add_owner(self.base + slot, n);
    }

    /// Keeps `max` at least the thread's own gauge. Only this thread writes `max`, so it is a
    /// plain load and store, and only when the gauge has grown past it.
    #[inline]
    fn raise_max(&self, gauge: usize, max: usize) {
        raise(self.block, self.base + gauge, self.base + max);
    }

    /// A connection was accepted at `now_ms`.
    #[inline]
    pub fn connection_opened(&self, now_ms: u64) {
        self.add(fe::CONNECTIONS_TOTAL, 1);
        self.add(fe::CONNECTIONS_CURRENT, 1);
        self.raise_max(fe::CONNECTIONS_CURRENT, fe::CONNECTIONS_MAX);
        rate::record(self.block, self.base + fe::CONN_RATE, now_ms, 1);
    }

    /// A connection that was accepted by this thread was closed.
    #[inline]
    pub fn connection_closed(&self) {
        self.add(fe::CONNECTIONS_CURRENT, u64::MAX);
    }

    /// A request arrived at `now_ms`.
    #[inline]
    pub fn request(&self, now_ms: u64) {
        self.add(fe::REQUESTS_TOTAL, 1);
        rate::record(self.block, self.base + fe::REQ_RATE, now_ms, 1);
    }

    /// `n` request bytes were received from a client.
    #[inline]
    pub fn bytes_in(&self, n: u64) {
        self.add(fe::BYTES_IN, n);
    }

    /// `n` response bytes were sent to a client.
    #[inline]
    pub fn bytes_out(&self, n: u64) {
        self.add(fe::BYTES_OUT, n);
    }

    /// A response with `status` was sent.
    #[inline]
    pub fn response(&self, status: u16) {
        self.add(fe::RESPONSES + response_class(status), 1);
    }

    /// A request was refused by a rule (rate limit, deny).
    #[inline]
    pub fn denied(&self) {
        self.add(fe::DENIED, 1);
    }

    /// A request failed to parse or was aborted.
    #[inline]
    pub fn error(&self) {
        self.add(fe::ERRORS, 1);
    }
}

/// Writes to a backend's or a server's slots. Obtained from [`ThreadStats::backend`]
/// or [`ThreadStats::server`]. Both kinds share one layout.
#[derive(Clone, Copy)]
pub struct BackendCounters<'a> {
    block: &'a Block,
    base: usize,
}

impl BackendCounters<'_> {
    #[inline]
    fn add(&self, slot: usize, n: u64) {
        self.block.add_owner(self.base + slot, n);
    }

    /// Keeps `max` at least the thread's own gauge, as for frontends.
    #[inline]
    fn raise_max(&self, gauge: usize, max: usize) {
        raise(self.block, self.base + gauge, self.base + max);
    }

    /// A session was started on this object at `now_ms`.
    #[inline]
    pub fn session_opened(&self, now_ms: u64) {
        self.add(be::SESSIONS_TOTAL, 1);
        self.add(be::SESSIONS_CURRENT, 1);
        self.raise_max(be::SESSIONS_CURRENT, be::SESSIONS_MAX);
        rate::record(self.block, self.base + be::REQ_RATE, now_ms, 1);
    }

    /// A request holds a place from now on, until [`session_closed`](Self::session_closed). For those that
    /// are counted by [`request`](Self::request) when they are over: this only keeps the most at once.
    #[inline]
    pub fn place_taken(&self) {
        self.add(be::SESSIONS_CURRENT, 1);
        self.raise_max(be::SESSIONS_CURRENT, be::SESSIONS_MAX);
    }

    /// A session that was started by this thread ended.
    #[inline]
    pub fn session_closed(&self) {
        self.add(be::SESSIONS_CURRENT, u64::MAX);
    }

    /// A request was forwarded at `now_ms`.
    #[inline]
    pub fn request(&self, now_ms: u64) {
        self.add(be::REQUESTS_TOTAL, 1);
        rate::record(self.block, self.base + be::REQ_RATE, now_ms, 1);
    }

    /// `n` request bytes were received from clients (HAProxy `bin`).
    #[inline]
    pub fn bytes_in(&self, n: u64) {
        self.add(be::BYTES_IN, n);
    }

    /// `n` response bytes were sent to clients (HAProxy `bout`).
    #[inline]
    pub fn bytes_out(&self, n: u64) {
        self.add(be::BYTES_OUT, n);
    }

    /// A response with `status` came back from the server.
    #[inline]
    pub fn response(&self, status: u16) {
        self.add(be::RESPONSES + response_class(status), 1);
    }

    /// A connection attempt failed (HAProxy `econ`).
    #[inline]
    pub fn connect_error(&self) {
        self.add(be::CONNECT_ERRORS, 1);
    }

    /// A response failed (HAProxy `eresp`).
    #[inline]
    pub fn response_error(&self) {
        self.add(be::RESPONSE_ERRORS, 1);
    }

    /// The client has left before the end (HAProxy `cli_abrt`).
    #[inline]
    pub fn client_abort(&self) {
        self.add(be::CLIENT_ABORTS, 1);
    }

    /// The server has broken off what it was sending (HAProxy `srv_abrt`).
    #[inline]
    pub fn server_abort(&self) {
        self.add(be::SERVER_ABORTS, 1);
    }

    /// A connection was retried (HAProxy `wretr`).
    #[inline]
    pub fn retry(&self) {
        self.add(be::RETRIES, 1);
    }

    /// Records the time it took to connect.
    #[inline]
    pub fn connect_time(&self, d: Duration) {
        self.observe(be::CONNECT_HIST, d);
    }

    /// Records the time from sending the request to the first response byte.
    #[inline]
    pub fn response_time(&self, d: Duration) {
        self.observe(be::RESPONSE_HIST, d);
    }

    /// Records the total time of a request or session.
    #[inline]
    pub fn total_time(&self, d: Duration) {
        self.observe(be::TOTAL_HIST, d);
    }

    /// One observation: a bucket increment and the sum, both plain writes.
    #[inline]
    fn observe(&self, hist_base: usize, d: Duration) {
        let us = duration_us(d);
        self.add(hist_base + bucket_index(us), 1);
        self.add(hist_base + hist::SUM_SLOT, us);
    }
}
