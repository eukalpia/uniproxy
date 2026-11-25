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
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::error::Error;
use crate::handshake::{
    self, DEFAULT_RELATIVE_PID, DOWNGRADE_MINOR_VERSION, MAJOR_VERSION, MAX_LINE_LEN,
    MINOR_VERSION, STATUS_HOST, STATUS_OK, STATUS_PEER, STATUS_PROTO, STATUS_TRY_AGAIN,
    STATUS_VERSION,
};
use crate::store::TableStore;
use crate::table::{KeyType, check_name};
use crate::timing::{HANDSHAKE_TIMEOUT_MS, HEARTBEAT_INTERVAL_MS, PEER_RECONNECT_TIMEOUT_MS};
use crate::wire::{
    self, CLASS_CONTROL, CLASS_ERROR, CLASS_STICKTABLE, CTRL_HEARTBEAT, CTRL_RESYNC_CONFIRM,
    CTRL_RESYNC_FINISHED, CTRL_RESYNC_PARTIAL, CTRL_RESYNC_REQUEST, ERR_PROTOCOL, ERR_SIZE_LIMIT,
    Layout, OutUpdate, STKT_ACK, STKT_DEFINE, STKT_INCUPDATE, STKT_INCUPDATE_TIMED, STKT_SWITCH,
    STKT_UPDATE, STKT_UPDATE_TIMED, control_frame, encode_define_frame, encode_update_frame,
    error_frame,
};

/// Most tables a session can define or hold (`number of tables per session <= 256`).
pub const MAX_TABLES: usize = 256;

/// Which side opened the TCP connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// We connected out and send the hello first.
    Connect,
    /// The peer connected to us and sends the hello first.
    Accept,
}

/// Why a session ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CloseReason {
    /// We refused the handshake with this status (the status line was sent).
    RefusedHandshake(u16),
    /// The peer answered our hello with this status.
    RejectedHandshake(u16),
    /// The peer sent something we could not accept. A protocol error was sent back.
    ProtocolError,
    /// The peer sent a message over the size limit. A size-limit error was sent back.
    SizeLimit,
    /// The peer sent a protocol error message.
    PeerProtocolError,
    /// The peer sent a size-limit error message.
    PeerSizeLimit,
    /// No handshake or no traffic within the timeout.
    Timeout,
    /// The host called [`Session::close`].
    Shutdown,
}

/// Something the host should know about, returned from `feed` and `on_tick`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// Handshake completed in both directions.
    Established,
    /// The peer defined a table. `table` is the peer's id for it. `matched` is false when no
    /// local table has the same name, key type and key length. Its updates are then skipped.
    TableDefined {
        /// The peer's table id.
        table: u32,
        /// Table name (lossy UTF-8).
        name: String,
        /// Whether a local table matches.
        matched: bool,
    },
    /// A peer update was applied to a local table.
    EntryUpdated {
        /// Local table id (1-based, in the order of [`Session::add_table`]).
        table: u32,
        /// The entry key.
        key: Vec<u8>,
        /// The update id from the peer.
        update_id: u32,
    },
    /// The peer acknowledged our updates up to `update_id` for a local table.
    Acked {
        /// Local table id.
        table: u32,
        /// Acknowledged update id.
        update_id: u32,
    },
    /// The peer asked us for a full resync. We are sending it.
    ResyncRequested,
    /// The peer finished a resync with us. `partial` means the peer does not consider itself
    /// up to date.
    ResyncFinished {
        /// Whether the sender is not up to date.
        partial: bool,
    },
    /// The peer sent a heartbeat.
    Heartbeat,
    /// The session ended.
    Closed(CloseReason),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    AcceptVersion,
    AcceptHost,
    AcceptPeer,
    ConnectStatus,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Phase {
    Handshake(Step),
    Established,
    Closed(CloseReason),
}

/// Per-table state of one session (HAProxy's `shared_table`).
#[derive(Debug)]
struct LocalTable {
    /// Local id, 1-based.
    id: u32,
    store: Arc<Mutex<TableStore>>,
    name: String,
    key_type: KeyType,
    key_len: usize,
    /// Last update id we pushed to the peer.
    last_pushed: u32,
    /// Last update id the peer acknowledged (HAProxy's `update`).
    acked: u32,
    /// Last update id we received from the peer for this table.
    last_get: u32,
    /// Last update id we acknowledged to the peer.
    last_acked: u32,
    /// The table id the peer announced for this table. 0 if none.
    remote_id: u32,
    /// Layout of the peer's updates for this table, after a matching define.
    layout: Option<Layout>,
    /// The next update must carry its id (after connect, the peer's counter is unknown).
    force_id: bool,
}

/// One peers session. See the module docs for the calling convention.
#[derive(Debug)]
pub struct Session {
    role: Role,
    local_name: String,
    remote_name: String,
    known_peers: Vec<String>,
    busy: bool,
    pid: u32,
    rel_pid: u32,
    downgraded: bool,
    hello_pending: bool,
    up_to_date: bool,
    teach_on_connect: bool,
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
            busy: false,
            pid: 0,
            rel_pid: DEFAULT_RELATIVE_PID,
            downgraded: false,
            hello_pending: role == Role::Connect,
            up_to_date: true,
            teach_on_connect: false,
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

    /// Accepting side: answer 300 (try again) because another session with this peer is
    /// already up.
    pub fn with_busy(mut self, busy: bool) -> Self {
        self.busy = busy;
        self
    }

    /// Speak protocol minor 0. Used after the peer refused 2.1 with 502. Updates then go out
    /// untimed.
    pub fn with_downgrade(mut self) -> Self {
        self.downgraded = true;
        self
    }

    /// Whether we are not up to date. Sets FINISHED (true) or PARTIAL (false) in the resync.
    pub fn with_up_to_date(mut self, up_to_date: bool) -> Self {
        self.up_to_date = up_to_date;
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

    /// Marks this session as learning from the peer without sending a request. The new
    /// process uses this when the old one teaches on connect.
    pub fn expect_resync(&mut self) {
        self.learning = true;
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
        Some(frame)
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
                        lock(&t.store).expire(now);
                    }
                }
            }
            Phase::Closed(_) => {}
        }
        std::mem::take(&mut self.events)
    }

    fn fail(&mut self, reason: CloseReason, frame: Option<Vec<u8>>) {
        if self.is_closed() {
            return;
        }
        if let Some(f) = frame {
            self.out.push_back(f);
        }
        self.phase = Phase::Closed(reason.clone());
        self.events.push(Event::Closed(reason));
    }

    fn refuse(&mut self, code: u16) {
        self.out.push_back(handshake::encode_status(code));
        self.fail(CloseReason::RefusedHandshake(code), None);
    }

    fn process(&mut self) {
        loop {
            match self.phase.clone() {
                Phase::Closed(_) => {
                    self.rx_pos = self.rx.len();
                    return;
                }
                Phase::Handshake(step) => {
                    if !self.step_handshake(step) {
                        return;
                    }
                }
                Phase::Established => {
                    let parsed = match wire::parse_frame(&self.rx[self.rx_pos..]) {
                        Ok(None) => return,
                        Ok(Some((f, used))) => Ok((f.class, f.kind, f.body.to_vec(), used)),
                        Err(e) => Err(e),
                    };
                    match parsed {
                        Ok((class, kind, body, used)) => {
                            self.rx_pos += used;
                            self.last_rx = self.now;
                            self.on_frame(class, kind, &body);
                        }
                        Err(Error::TooLarge(_)) => {
                            self.fail(CloseReason::SizeLimit, Some(error_frame(ERR_SIZE_LIMIT)));
                        }
                        Err(_) => {
                            self.fail(CloseReason::ProtocolError, Some(error_frame(ERR_PROTOCOL)));
                        }
                    }
                }
            }
        }
    }

    /// Next handshake line and what it means. Returns `true` if the loop should continue.
    fn step_handshake(&mut self, step: Step) -> bool {
        let line = match self.next_line() {
            None => return false,
            Some(Err(())) => {
                self.refuse(STATUS_PROTO);
                return false;
            }
            Some(Ok(line)) => line,
        };
        match step {
            Step::AcceptVersion => {
                let prefix: &[u8] = b"HAProxyS ";
                if !line.starts_with(prefix) {
                    self.refuse(STATUS_PROTO);
                    return false;
                }
                match handshake::parse_version(&line[prefix.len()..]) {
                    Ok((maj, min)) if maj == MAJOR_VERSION && min <= MINOR_VERSION => {
                        if min == DOWNGRADE_MINOR_VERSION {
                            self.downgraded = true;
                        }
                        self.phase = Phase::Handshake(Step::AcceptHost);
                        true
                    }
                    _ => {
                        self.refuse(STATUS_VERSION);
                        false
                    }
                }
            }
            Step::AcceptHost => {
                if line.as_slice() != self.local_name.as_bytes() {
                    self.refuse(STATUS_HOST);
                    return false;
                }
                self.phase = Phase::Handshake(Step::AcceptPeer);
                true
            }
            Step::AcceptPeer => {
                let Some(sp) = line.iter().position(|&b| b == b' ') else {
                    self.refuse(STATUS_PROTO);
                    return false;
                };
                let name = &line[..sp];
                let Some(known) = self
                    .known_peers
                    .iter()
                    .find(|k| k.as_bytes() == name)
                    .cloned()
                else {
                    self.refuse(STATUS_PEER);
                    return false;
                };
                if self.busy {
                    self.refuse(STATUS_TRY_AGAIN);
                    return false;
                }
                self.remote_name = known;
                self.out.push_back(handshake::encode_status(STATUS_OK));
                self.establish();
                true
            }
            Step::ConnectStatus => match handshake::parse_status(&line) {
                Ok(STATUS_OK) => {
                    self.establish();
                    true
                }
                Ok(code) => {
                    self.fail(CloseReason::RejectedHandshake(code), None);
                    false
                }
                Err(_) => {
                    self.fail(CloseReason::ProtocolError, None);
                    false
                }
            },
        }
    }

    fn next_line(&mut self) -> Option<Result<Vec<u8>, ()>> {
        let rest = &self.rx[self.rx_pos..];
        match rest.iter().position(|&b| b == b'\n') {
            None => {
                if rest.len() > MAX_LINE_LEN {
                    Some(Err(()))
                } else {
                    None
                }
            }
            Some(p) => {
                let mut line = &rest[..p];
                if line.last() == Some(&b'\r') {
                    line = &line[..line.len() - 1];
                }
                let result = if line.len() > MAX_LINE_LEN {
                    Err(())
                } else {
                    Ok(line.to_vec())
                };
                self.rx_pos += p + 1;
                Some(result)
            }
        }
    }

    fn establish(&mut self) {
        self.phase = Phase::Established;
        self.last_rx = self.now;
        self.last_tx = self.now;
        self.events.push(Event::Established);
        for t in &mut self.tables {
            let localupdate = lock(&t.store).localupdate();
            // Resume from what the peer acknowledged. If the peer acknowledged an id above
            // our counter (we restarted), resend everything.
            let acked = self.progress_in.get(&t.name).copied().unwrap_or(0);
            t.acked = acked;
            t.last_pushed = if acked > localupdate { 0 } else { acked };
            t.last_get = 0;
            t.last_acked = 0;
            t.remote_id = 0;
            t.layout = None;
            t.force_id = true;
        }
        self.rx_table = None;
        self.tx_table = None;
        if self.teach_on_connect {
            self.teaching = true;
            self.teach_finished = false;
            for t in &mut self.tables {
                t.last_pushed = 0;
            }
        }
    }

    fn on_frame(&mut self, class: u8, kind: u8, body: &[u8]) {
        let res = match class {
            CLASS_CONTROL => {
                self.on_control(kind);
                Ok(())
            }
            CLASS_ERROR => {
                match kind {
                    ERR_PROTOCOL => self.fail(CloseReason::PeerProtocolError, None),
                    ERR_SIZE_LIMIT => self.fail(CloseReason::PeerSizeLimit, None),
                    _ => {}
                }
                Ok(())
            }
            CLASS_STICKTABLE => self.on_sticktable(kind, body),
            // Class 255 is reserved and any other class is unknown: refuse it.
            _ => Err(Error::Malformed("unknown message class")),
        };
        match res {
            Ok(()) => {}
            Err(Error::TooLarge(_)) => {
                self.fail(CloseReason::SizeLimit, Some(error_frame(ERR_SIZE_LIMIT)))
            }
            Err(_) => self.fail(CloseReason::ProtocolError, Some(error_frame(ERR_PROTOCOL))),
        }
    }

    fn on_control(&mut self, kind: u8) {
        match kind {
            CTRL_RESYNC_REQUEST => {
                for t in &mut self.tables {
                    t.last_pushed = 0;
                }
                self.teaching = true;
                self.teach_finished = false;
                self.events.push(Event::ResyncRequested);
            }
            CTRL_RESYNC_FINISHED | CTRL_RESYNC_PARTIAL => {
                self.learning = false;
                self.events.push(Event::ResyncFinished {
                    partial: kind == CTRL_RESYNC_PARTIAL,
                });
                self.out.push_back(control_frame(CTRL_RESYNC_CONFIRM));
            }
            CTRL_RESYNC_CONFIRM => {
                self.teaching = false;
                self.teach_finished = false;
            }
            CTRL_HEARTBEAT => self.events.push(Event::Heartbeat),
            // Unknown control types are ignored, as peers.c does.
            _ => {}
        }
    }

    fn on_sticktable(&mut self, kind: u8, body: &[u8]) -> Result<(), Error> {
        match kind {
            STKT_DEFINE => self.on_define(body),
            STKT_SWITCH => {
                let id = wire::parse_switch(body)?;
                self.rx_table = if id == 0 {
                    None
                } else {
                    self.tables.iter().position(|t| t.remote_id == id)
                };
                Ok(())
            }
            STKT_UPDATE | STKT_INCUPDATE | STKT_UPDATE_TIMED | STKT_INCUPDATE_TIMED => {
                self.on_update(kind, body)
            }
            STKT_ACK => self.on_ack(body),
            // Unknown stick-table types are skipped by their length.
            _ => Ok(()),
        }
    }

    fn on_define(&mut self, body: &[u8]) -> Result<(), Error> {
        let d = wire::parse_define(body)?;
        let remote_id = u32::try_from(d.local_id).map_err(|_| Error::Malformed("table id"))?;
        if !self.defined_ids.contains(&remote_id) {
            if self.defined_ids.len() >= MAX_TABLES {
                return Err(Error::TooManyTables);
            }
            self.defined_ids.insert(remote_id);
        }
        for t in &mut self.tables {
            if t.remote_id == remote_id {
                t.remote_id = 0;
                t.layout = None;
            }
        }
        let layout = if d.unknown_bits {
            None
        } else {
            Layout::from_define(&d)
        };
        let found = layout.as_ref().and_then(|l| {
            self.tables.iter().position(|t| {
                t.name.as_bytes() == d.name.as_slice()
                    && t.key_type == l.key_type
                    && t.key_len == l.key_len
            })
        });
        match found {
            Some(i) => {
                let t = &mut self.tables[i];
                t.remote_id = remote_id;
                t.layout = layout;
                self.rx_table = Some(i);
            }
            None => self.rx_table = None,
        }
        self.events.push(Event::TableDefined {
            table: remote_id,
            name: String::from_utf8_lossy(&d.name).into_owned(),
            matched: found.is_some(),
        });
        Ok(())
    }

    fn on_update(&mut self, kind: u8, body: &[u8]) -> Result<(), Error> {
        // No definition selected: the update is for a table we do not have. Skip it.
        let Some(i) = self.rx_table else {
            return Ok(());
        };
        let Some(layout) = self.tables[i].layout.clone() else {
            return Ok(());
        };
        let up = wire::parse_update(kind, body, self.now, &layout)?;
        let now = self.now;
        let t = &mut self.tables[i];
        // Unlike peers.c, updates received during a resync are acknowledged too. Otherwise a
        // reconnect after the resync would resend everything the peer already applied.
        let update_id = up.update_id.unwrap_or_else(|| t.last_get.wrapping_add(1));
        t.last_get = update_id;
        let (incoming, expire) = {
            let s = lock(&t.store);
            let def = s.def();
            let mut incoming = Vec::new();
            for (ty, vals) in &up.values {
                // Local-only types are not taken from peers.
                if ty.is_local() {
                    continue;
                }
                if let Some(j) = def.data_index(*ty) {
                    incoming.push((j, vals.clone()));
                }
            }
            let expire = up.expire_ms.map_or(def.expire_ms, |e| e.min(def.expire_ms));
            (incoming, expire)
        };
        let applied = lock(&t.store).apply_remote(now, &up.key, &incoming, expire);
        if applied {
            self.events.push(Event::EntryUpdated {
                table: t.id,
                key: up.key,
                update_id,
            });
        }
        Ok(())
    }

    fn on_ack(&mut self, body: &[u8]) -> Result<(), Error> {
        let (table, update) = wire::parse_ack(body)?;
        if let Some(t) = self.tables.iter_mut().find(|t| t.id == table) {
            t.acked = update;
            self.events.push(Event::Acked {
                table: t.id,
                update_id: update,
            });
        }
        Ok(())
    }

    fn next_output(&mut self) -> Option<Vec<u8>> {
        if self.hello_pending {
            self.hello_pending = false;
            let mut hello = Vec::new();
            let minor = if self.downgraded {
                DOWNGRADE_MINOR_VERSION
            } else {
                MINOR_VERSION
            };
            handshake::encode_hello(
                &mut hello,
                minor,
                &self.remote_name,
                &self.local_name,
                self.pid,
                self.rel_pid,
            );
            return Some(hello);
        }
        if let Some(f) = self.out.pop_front() {
            return Some(f);
        }
        if !matches!(self.phase, Phase::Established) {
            return None;
        }
        if self.heartbeat_pending {
            self.heartbeat_pending = false;
            return Some(control_frame(CTRL_HEARTBEAT));
        }
        if let Some(f) = self.next_ack() {
            return Some(f);
        }
        if let Some(f) = self.next_table_frame() {
            return Some(f);
        }
        if self.teaching && !self.teach_finished {
            return Some(self.finish_teach());
        }
        None
    }

    fn next_ack(&mut self) -> Option<Vec<u8>> {
        for t in &mut self.tables {
            if t.remote_id != 0 && t.last_get != t.last_acked {
                t.last_acked = t.last_get;
                return Some(wire::encode_ack_frame(t.remote_id, t.last_get));
            }
        }
        None
    }

    /// Next define or update for the tables that have changes after their cursor. Teaching
    /// uses the same path (its cursors start at zero), so a teach is a full push.
    fn next_table_frame(&mut self) -> Option<Vec<u8>> {
        if self.teach_finished {
            return None;
        }
        let (now, timed, n) = (self.now, !self.downgraded, self.tables.len());
        loop {
            let i = (0..n)
                .map(|k| (self.rr + k) % n)
                .find(|&i| has_pending(&self.tables[i]))?;
            if self.tx_table != Some(i) {
                self.tx_table = Some(i);
                return Some(define_frame(&self.tables[i]));
            }
            self.rr = (i + 1) % n;
            if let Some(f) = update_frame(&mut self.tables[i], now, timed) {
                return Some(f);
            }
        }
    }

    fn finish_teach(&mut self) -> Vec<u8> {
        self.teach_finished = true;
        for t in &mut self.tables {
            t.last_pushed = lock(&t.store).localupdate();
        }
        let kind = if self.up_to_date {
            CTRL_RESYNC_FINISHED
        } else {
            CTRL_RESYNC_PARTIAL
        };
        control_frame(kind)
    }
}

fn has_pending(t: &LocalTable) -> bool {
    lock(&t.store).next_change_after(t.last_pushed).is_some()
}

fn define_frame(t: &LocalTable) -> Vec<u8> {
    let s = lock(&t.store);
    encode_define_frame(t.id, s.def())
}

/// The next update of `t`, or `None` if the entry it refers to vanished (the cursor moves on).
fn update_frame(t: &mut LocalTable, now: u64, timed: bool) -> Option<Vec<u8>> {
    let (id, key) = {
        let s = lock(&t.store);
        let (id, key) = s.next_change_after(t.last_pushed)?;
        (id, key.to_vec())
    };
    let entry = {
        let s = lock(&t.store);
        s.get(&key)
            .map(|v| (v.to_vec(), s.expire_at(&key).unwrap_or(0)))
    };
    let Some((values, expire_at)) = entry else {
        t.last_pushed = id;
        return None;
    };
    // After a connect the peer's counter is unknown, so the first id is always explicit. A
    // gap in the log also needs an explicit id; a consecutive one does not.
    let use_id = t.force_id || t.last_pushed == 0 || id.wrapping_sub(t.last_pushed) != 1;
    t.force_id = false;
    let expire_ms = timed.then(|| u32::try_from(expire_at.saturating_sub(now)).unwrap_or(u32::MAX));
    let frame = {
        let s = lock(&t.store);
        encode_update_frame(
            now,
            s.def(),
            &OutUpdate {
                update_id: use_id.then_some(id),
                expire_ms,
                key: &key,
                values: &values,
            },
        )
    };
    t.last_pushed = id;
    Some(frame)
}
