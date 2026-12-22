//! The state of one session: the handshake step, the phase, and the per-table state
//! (`LocalTable`, HAProxy's `shared_table`).

use std::sync::{Arc, Mutex};
use crate::store::TableStore;
use crate::table::KeyType;
use crate::wire::Layout;
use super::event::CloseReason;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Step {
    AcceptVersion,
    AcceptHost,
    AcceptPeer,
    ConnectStatus,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Phase {
    Handshake(Step),
    Established,
    Closed(CloseReason),
}

/// Per-table state of one session (HAProxy's `shared_table`).
#[derive(Debug)]
pub(super) struct LocalTable {
    /// Local id, 1-based.
    pub(super) id: u32,
    pub(super) store: Arc<Mutex<TableStore>>,
    pub(super) name: String,
    pub(super) key_type: KeyType,
    pub(super) key_len: usize,
    /// Last update id we pushed to the peer.
    pub(super) last_pushed: u32,
    /// Last update id the peer acknowledged (HAProxy's `update`).
    pub(super) acked: u32,
    /// Last update id we received from the peer for this table.
    pub(super) last_get: u32,
    /// Last update id we acknowledged to the peer.
    pub(super) last_acked: u32,
    /// The table id the peer announced for this table. 0 if none.
    pub(super) remote_id: u32,
    /// Layout of the peer's updates for this table, after a matching define.
    pub(super) layout: Option<Layout>,
    /// The next update must carry its id (after connect, the peer's counter is unknown).
    pub(super) force_id: bool,
}
