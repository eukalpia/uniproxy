//! Sans-IO peers session: one TCP connection to one remote peer, with no sockets.
//!
//! The host pushes bytes in with [`Session::feed`], pulls bytes out with
//! [`Session::poll_output`] until it returns `None`, and calls [`Session::on_tick`] with the
//! current time in milliseconds. Every method is synchronous and deterministic. The host
//! holds the clock, the sockets and the reconnect policy.
//!
//! Local tables are shared as `Arc<Mutex<TableStore>>`. Several sessions (one per remote
//! peer) can share the same table, as HAProxy shares one stick table across peer sessions.
//! Writes made by the host go into the table's update log, and each session pushes from that
//! log at its own cursor. Values learned from a peer are applied to the table of the same name.
//!
//! The clock used by `feed` and `poll_output` is the one from the last `on_tick`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use crate::error::Error;
use crate::store::TableStore;
use crate::table::check_name;
use crate::handshake::DEFAULT_RELATIVE_PID;
use crate::timing::{HANDSHAKE_TIMEOUT_MS, HEARTBEAT_INTERVAL_MS, PEER_RECONNECT_TIMEOUT_MS};
use crate::wire::{CTRL_RESYNC_REQUEST, control_frame};
use self::state::{LocalTable, Phase, Step};

mod event;
mod receive;
mod send;
mod state;

pub use event::{CloseReason, Counts, Event, Role, TableCursor};

/// Most tables a session can define or hold (`number of tables per session <= 256`).
pub const MAX_TABLES: usize = 256;

/// Entries expired per table on one `on_tick` call so a burst of simultaneous expiries drains
/// incrementally without stalling the peers loop.
const EXPIRE_PER_TICK: usize = 256;

/// The number of the next session. 0 is none.
static NUMBERS: AtomicU64 = AtomicU64::new(1);

/// One peers session. See the module docs for the calling convention.
#[derive(Debug)]
pub struct Session {
    role: Role,
    local_name: String,
    remote_name: String,
    known_peers: Vec<String>,
    /// Names the client certificate of this connection identifies its holder by, when TLS
    /// authenticated it. The peer named in the handshake must be one of them.
    certificate: Option<Vec<String>>,
    busy: bool,
    /// No other session of the process has it.
    number: u64,
    /// Peers whose sessions this connection may not replace.
    kept_peers: Vec<String>,
    pid: u32,
    rel_pid: u32,
    downgraded: bool,
    hello_pending: bool,
    up_to_date: bool,
    teach_on_connect: bool,
    /// The shard of the member this session talks to (0: all entries go to it).
    member_shard: u32,
    /// Shards by member name: an accepting session learns its member's shard from the hello.
    shard_of_peers: Vec<(String, u32)>,
    /// What the session has moved, for `show peers`.
    counts: Counts,
    /// The last call of `poll_output` stopped on its budget: more frames wait without any event.
    more: bool,
    progress_in: BTreeMap<String, u32>,
    phase: Phase,
    rx: Vec<u8>,
    rx_pos: usize,
    out: VecDeque<Vec<u8>>,
    events: Vec<Event>,
    now: u64,
    started_at: Option<u64>,
    last_rx: u64,
    last_tx: u64,
    heartbeat_pending: bool,
    tables: Vec<LocalTable>,
    defined_ids: BTreeSet<u32>,
    rx_table: Option<usize>,
    tx_table: Option<usize>,
    rr: usize,
    teaching: bool,
    teach_finished: bool,
    learning: bool,
}

fn lock(store: &Arc<Mutex<TableStore>>) -> MutexGuard<'_, TableStore> {
    store.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Session {
    /// A new session between `local_name` and `remote_name`. A connecting session queues its
    /// hello at once. An accepting session expects the peer's hello first.
    ///
    /// Names are 1 to 256 bytes with no whitespace or control characters.
    pub fn new(role: Role, local_name: &str, remote_name: &str) -> Result<Self, Error> {
        check_name(local_name.as_bytes())?;
        check_name(remote_name.as_bytes())?;
        let step = match role {
            Role::Connect => Step::ConnectStatus,
            Role::Accept => Step::AcceptVersion,
        };
        Ok(Self {
            role,
            local_name: local_name.to_owned(),
            remote_name: remote_name.to_owned(),
            known_peers: vec![remote_name.to_owned()],
            certificate: None,
            busy: false,
            number: NUMBERS.fetch_add(1, Relaxed),
            kept_peers: Vec::new(),
            pid: 0,
            rel_pid: DEFAULT_RELATIVE_PID,
            downgraded: false,
            hello_pending: role == Role::Connect,
            up_to_date: true,
            teach_on_connect: false,
            member_shard: 0,
            shard_of_peers: Vec::new(),
            more: false,
            counts: Counts::default(),
            progress_in: BTreeMap::new(),
            phase: Phase::Handshake(step),
            rx: Vec::new(),
            rx_pos: 0,
            out: VecDeque::new(),
            events: Vec::new(),
            now: 0,
            started_at: None,
            last_rx: 0,
            last_tx: 0,
            heartbeat_pending: false,
            tables: Vec::new(),
            defined_ids: BTreeSet::new(),
            rx_table: None,
            tx_table: None,
            rr: 0,
            teaching: false,
            teach_finished: false,
            learning: false,
        })
    }

    /// Which side opened the connection.
    pub fn role(&self) -> Role {
        self.role
    }

    /// Process id and relative process id for the hello (`<local> <pid> <rel>`).
    pub fn with_process(mut self, pid: u32, relative_pid: u32) -> Self {
        self.pid = pid;
        self.rel_pid = relative_pid;
        self
    }

    /// Accepting side: the peer names we accept in the third hello line. Default: the
    /// remote name given to [`Session::new`].
    pub fn with_known_peers(mut self, names: &[&str]) -> Self {
        self.known_peers = names.iter().map(|s| (*s).to_owned()).collect();
        self
    }

    /// Accepting side over TLS: the names of the client certificate (see
    /// [`crate::identity::certificate_names`]). The peer that the handshake names must be one of
    /// them, or the handshake is refused with 504. Without a call, no check is made.
    pub fn with_certificate_names(mut self, names: Vec<String>) -> Self {
        self.certificate = Some(names.into_iter().map(|n| n.to_ascii_lowercase()).collect());
        self
    }

    /// Accepting side: answer 300 (try again) because another session with this peer is
    /// already up.
    pub fn with_busy(mut self, busy: bool) -> Self {
        self.busy = busy;
        self
    }

    /// Accepting side, while the handshake lasts: peers that have a session already which this
    /// connection may not replace. One that names such a peer is closed without an answer: a HAProxy
    /// tries again after that, but never after a 300.
    pub fn set_kept_peers(&mut self, names: Vec<String>) {
        self.kept_peers = names;
    }

    /// Speak protocol minor 0. Used after the peer refused 2.1 with 502. Updates then go out
    /// untimed.
    pub fn with_downgrade(mut self) -> Self {
        self.downgraded = true;
        self
    }

    /// See [`Session::set_up_to_date`].
    pub fn with_up_to_date(mut self, up_to_date: bool) -> Self {
        self.up_to_date = up_to_date;
        self
    }

    /// Whether we have everything there is, which is what the peer is told at the end of a full
    /// answer: FINISHED, or PARTIAL, and then it asks another one too. What counts is the moment
    /// when the end is sent, so the host says it whenever it may have changed.
    pub fn set_up_to_date(&mut self, up_to_date: bool) {
        self.up_to_date = up_to_date;
    }

    /// The shard of the member: only the entries of this shard are sent to it. 0 (the default)
    /// sends all entries, which is what a member without a `shard` gets.
    pub fn with_shard(mut self, shard: u32) -> Self {
        self.member_shard = shard;
        self
    }

    /// Whether the last `poll_output` gave up after a budget of entries that it passed over, so
    /// that frames are still waiting although it returned `None`. Reading it clears it. The host
    /// then yields to its other tasks and calls `poll_output` again, without waiting for a
    /// network event.
    pub fn more_work(&mut self) -> bool {
        std::mem::take(&mut self.more)
    }

    /// The shard of each member, by name. An accepting session takes the shard of the member whose
    /// hello it accepts, as it cannot know it before.
    pub fn with_shards_of(mut self, shards: &[(String, u32)]) -> Self {
        self.shard_of_peers = shards.to_vec();
        self
    }

    /// Teach the peer everything as soon as the handshake completes. This is what an old local
    /// process does for the new one during a reload.
    pub fn with_teach_on_connect(mut self) -> Self {
        self.teach_on_connect = true;
        self
    }

    /// Acknowledged update per table name, carried over from a previous session with the same
    /// peer. Only updates after these ids are resent on connect. See [`Session::progress`].
    pub fn with_progress(mut self, progress: BTreeMap<String, u32>) -> Self {
        self.progress_in = progress;
        self
    }

    /// Adds a local table. Returns its local id (1-based). A table must have a unique name.
    pub fn add_table(&mut self, store: Arc<Mutex<TableStore>>) -> Result<u32, Error> {
        if self.tables.len() >= MAX_TABLES {
            return Err(Error::TooManyTables);
        }
        let (name, key_type, key_len) = {
            let s = lock(&store);
            let d = s.def();
            (d.name.clone(), d.key_type, d.key_len)
        };
        if self.tables.iter().any(|t| t.name == name) {
            return Err(Error::Config("duplicate table name"));
        }
        let id = self.tables.len() as u32 + 1;
        self.tables.push(LocalTable {
            id,
            store,
            name,
            key_type,
            key_len,
            last_pushed: 0,
            acked: 0,
            last_get: 0,
            last_acked: 0,
            remote_id: 0,
            layout: None,
            force_id: true,
            scan: None,
        });
        Ok(id)
    }

    /// Asks the peer for a full resync (HAProxy's learner side). Only valid once established.
    /// Returns `false` otherwise.
    pub fn request_resync(&mut self) -> bool {
        if !matches!(self.phase, Phase::Established) {
            return false;
        }
        self.learning = true;
        self.out.push_back(control_frame(CTRL_RESYNC_REQUEST));
        true
    }

    /// Acknowledged update per table name. Store it, then pass it to
    /// [`Session::with_progress`] when the peer reconnects.
    pub fn progress(&self) -> BTreeMap<String, u32> {
        self.tables
            .iter()
            .map(|t| (t.name.clone(), t.acked))
            .collect()
    }

    /// The peer's name: from the hello for an accepting session, the target for a connecting one.
    pub fn remote_name(&self) -> &str {
        &self.remote_name
    }

    /// Whether this session is learning from the peer (a resync is in progress).
    pub fn is_learning(&self) -> bool {
        self.learning
    }

    /// Whether the handshake completed and the session has not ended.
    pub fn is_established(&self) -> bool {
        matches!(self.phase, Phase::Established)
    }

    /// Whether this session is still sending its tables to the peer that taught from it: a teacher
    /// waits for the confirmation of its last table before it closes.
    pub fn is_teaching(&self) -> bool {
        self.teaching
    }

    /// Whether the session has ended.
    pub fn is_closed(&self) -> bool {
        matches!(self.phase, Phase::Closed(_))
    }

    /// Why the session ended, if it did.
    pub fn close_reason(&self) -> Option<&CloseReason> {
        match &self.phase {
            Phase::Closed(r) => Some(r),
            _ => None,
        }
    }

    /// Ends the session without sending anything.
    pub fn close(&mut self) {
        self.fail(CloseReason::Shutdown, None);
    }

    /// Feeds bytes received from the peer. Returns the events they produced.
    pub fn feed(&mut self, data: &[u8]) -> Vec<Event> {
        if self.is_closed() {
            return std::mem::take(&mut self.events);
        }
        self.rx.extend_from_slice(data);
        self.process();
        if self.rx_pos > 0 {
            self.rx.drain(..self.rx_pos);
            self.rx_pos = 0;
        }
        std::mem::take(&mut self.events)
    }

    /// Next bytes to send, one message per call. `None` when nothing is pending. Frames that
    /// were queued before the session ended (error or status messages) are still returned.
    pub fn poll_output(&mut self) -> Option<Vec<u8>> {
        let frame = self.next_output()?;
        self.last_tx = self.now;
        self.counts.frames_out += 1;
        Some(frame)
    }

    /// What the session has moved so far.
    pub fn counts(&self) -> Counts {
        self.counts
    }

    /// For each table of the session: the acknowledged update, the last update sent, and the last
    /// local update of the table. The difference of the last two is what is still to send.
    pub fn table_cursors(&self) -> Vec<TableCursor> {
        self.tables
            .iter()
            .map(|t| {
                let s = lock(&t.store);
                TableCursor { name: t.name.clone(), acked: t.acked, pushed: t.last_pushed, local_update: s.localupdate() }
            })
            .collect()
    }

    /// Advances the clock to `now` (milliseconds, monotonic). Runs timeouts, schedules
    /// heartbeats, and expires table entries. Returns the events this produced.
    pub fn on_tick(&mut self, now: u64) -> Vec<Event> {
        self.now = now;
        let started = *self.started_at.get_or_insert(now);
        match self.phase.clone() {
            Phase::Handshake(_) => {
                if now.saturating_sub(started) >= HANDSHAKE_TIMEOUT_MS {
                    self.fail(CloseReason::Timeout, None);
                }
            }
            Phase::Established => {
                if now.saturating_sub(self.last_rx) >= PEER_RECONNECT_TIMEOUT_MS {
                    self.fail(CloseReason::Timeout, None);
                } else {
                    if !self.heartbeat_pending
                        && now.saturating_sub(self.last_tx) >= HEARTBEAT_INTERVAL_MS
                    {
                        self.heartbeat_pending = true;
                    }
                    for t in &self.tables {
                        lock(&t.store).expire_some(now, EXPIRE_PER_TICK);
                    }
                }
            }
            Phase::Closed(_) => {}
        }
        std::mem::take(&mut self.events)
    }
}
