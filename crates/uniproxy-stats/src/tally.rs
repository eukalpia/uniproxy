//! The counters of one server. They belong to the server, not to the registry: servers come and go
//! while the proxy runs.

use std::fmt;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex, PoisonError};

use crate::block::Block;
use crate::clear;
use crate::layout::be;
use crate::registry::BackendId;

/// The administrative state of a server, as its status shows it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Admin {
    /// Taking its share, as its health says.
    #[default]
    Ready,
    /// Takes no new connections (`drain`); the status is DRAIN.
    Drain,
    /// Out of the rotation (`maint`); the status is MAINT.
    Maint,
}

/// What a snapshot shows of a server beside its counters. The owner of the servers says it
/// before a snapshot is taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerState {
    /// The administrative state (`set server ... state`, `drain`, `maint`), which shows as the status
    /// whatever the health checks say.
    pub admin: Admin,
    /// Its number in the backend (HAProxy `sid`). Snapshots have the servers in this order.
    pub id: u32,
    /// Gets traffic, as far as the health checks are concerned.
    pub up: bool,
    /// It is up, and takes no new clients: it says so itself, or `set server ... health stopping` does.
    /// The status is NOLB.
    pub stopping: bool,
    /// Effective weight: during `slowstart` a part of the one that is set.
    pub weight: u32,
    /// Failed health checks.
    pub check_failures: u64,
    /// Up-to-down transitions.
    pub down_transitions: u64,
    /// When it last went up or down, on the clock of [`Registry::now_ms`](crate::Registry::now_ms).
    pub last_change_ms: u64,
}

impl Default for ServerState {
    fn default() -> Self {
        ServerState { id: 0, up: true, stopping: false, weight: 1, check_failures: 0, down_transitions: 0, last_change_ms: 0, admin: Admin::Ready }
    }
}

/// The counters of one server: [`Registry::add_server`](crate::Registry::add_server) makes them,
/// and [`ThreadStats::server`](crate::ThreadStats::server) counts.
pub struct Tally {
    pub(crate) backend: BackendId,
    pub(crate) name: String,
    pub(crate) backup: bool,
    pub(crate) guid: Option<String>,
    pub(crate) block: Block,
    state: Mutex<ServerState>,
}

impl fmt::Debug for Tally {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tally").field("name", &self.name).finish_non_exhaustive()
    }
}

impl Tally {
    pub(crate) fn new(
        (backend, name, backup, guid): (BackendId, String, bool, Option<String>),
        state: ServerState,
        threads: usize,
        clears: Arc<AtomicU64>,
    ) -> Tally {
        Tally { backend, name, backup, guid, block: Block::new(be::SLOTS, threads, clears), state: Mutex::new(state) }
    }

    /// The HAProxy `guid` of the server, if it has one.
    pub fn guid(&self) -> Option<&str> {
        self.guid.as_deref()
    }

    /// Sets what the next snapshots show of the server. Cold path, safe from any thread.
    pub fn set_state(&self, state: ServerState) {
        *self.state.lock().unwrap_or_else(PoisonError::into_inner) = state;
    }

    pub(crate) fn state(&self) -> ServerState {
        *self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Makes the cumulative counters start from zero. Those of the backend stay.
    pub fn clear(&self) {
        clear::object_cumulative().for_each(|slot| self.block.clear(slot));
    }
}
