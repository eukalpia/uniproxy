//! The entries one request tracks, and the [`StickTables`] that answer the rules for them.
//! Each method follows the matching function of HAProxy's `stick_table.c`; the notes say where
//! the outcome differs from the plain "value or nothing" reading.

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::Arc;
use std::time::Instant;

use uniproxy_acl::ctx::{Change, Entry, Found, Item, StickRequest, StickTables};
use uniproxy_acl::sample::Sample;
use uniproxy_stick::{DataType, StickEntry, StickTable, TrackGuard};

use super::Tables;
use super::count::count_status;
use super::key::{key_from_stored, sample_of, with_key};

impl std::fmt::Debug for StickState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StickState").field("http", &self.http).finish_non_exhaustive()
    }
}

/// One tracked counter: the table and the held entry.
type Slot = Option<(Arc<StickTable>, TrackGuard)>;

/// The entries one request tracks (`sc0`, `sc1`, ...), from its rules to the end of its response.
pub struct StickState {
    tables: Arc<Tables>,
    /// Where the clock of the tables starts.
    epoch: Instant,
    slots: RefCell<[Slot; 3]>,
    /// The counters after these, as far as one is tracked. Few configurations have them.
    more: RefCell<Vec<Slot>>,
    /// The status of the response has been counted.
    answered: Cell<bool>,
    /// The bytes of the request that have been counted, from the client and to it.
    told: [Cell<u64>; 2],
    /// An HTTP request: `track-sc` counts it as one (HAProxy counts it on HTTP rules only).
    http: bool,
    /// What the connection of a request tracks (`tcp-request`). These entries are the request's
    /// too, and their numbers are taken for it.
    session: Option<Rc<StickState>>,
}

impl StickState {
    pub fn new(tables: Arc<Tables>, epoch: Instant) -> Self {
        StickState { tables, epoch, slots: RefCell::new([None, None, None]), more: RefCell::default(), answered: Cell::new(false), told: Default::default(), http: true, session: None }
    }

    /// The state of a request on a connection that tracks the entries of `session`: they count the
    /// request now.
    pub fn of_request(tables: Arc<Tables>, epoch: Instant, session: Option<Rc<StickState>>) -> Self {
        if let Some(s) = &session {
            s.count_request();
        }
        StickState { session, ..StickState::new(tables, epoch) }
    }

    fn count_request(&self) {
        let now = self.now();
        self.each(|e| e.on_http_req(now));
    }

    /// The client went `n` times against its protocol.
    pub fn glitches(&self, n: u32) {
        let now = self.now();
        self.each(|e| e.on_glitches(now, n.into()));
    }

    /// A request on this connection was refused with `status` before it had a state of its own.
    pub fn refused_request(&self, status: u16) {
        let now = self.now();
        self.each(|e| {
            e.on_http_req(now);
            count_status(e, status, now);
        });
    }

    /// The state of a TCP connection: no requests and no responses, only connections, sessions and
    /// bytes.
    pub fn tcp(tables: Arc<Tables>, epoch: Instant) -> Self {
        StickState { http: false, ..StickState::new(tables, epoch) }
    }

    /// The session is set up (HAProxy `session_count_new`): every entry tracked so far counts a
    /// session. Called once per connection, after the `session` rules.
    pub fn session_started(&self) {
        let now = self.now();
        self.each(|e| e.on_sess(now));
    }

    /// Now, on the clock of the tables.
    fn now(&self) -> u64 {
        uniproxy_rt::now().saturating_duration_since(self.epoch).as_millis() as u64
    }

    /// Every tracked entry.
    fn each(&self, f: impl Fn(&StickEntry)) {
        for counter in 0..self.counters() {
            self.slot(counter, |_, guard| f(guard));
        }
    }

    /// Runs `f` on the tracked entry of `counter`, if there is one, and on its table.
    fn slot<R>(&self, counter: usize, f: impl FnOnce(&Arc<StickTable>, &TrackGuard) -> R) -> Option<R> {
        let (slots, more) = (self.slots.borrow(), self.more.borrow());
        match slots.get(counter).or_else(|| more.get(counter - slots.len())) {
            Some(Some((table, guard))) => Some(f(table, guard)),
            _ => self.session.as_ref()?.slot(counter, f),
        }
    }

    /// No counter from this one on is tracked, here or by the connection.
    fn counters(&self) -> usize {
        let own = self.slots.borrow().len() + self.more.borrow().len();
        self.session.as_ref().map_or(own, |s| s.counters().max(own))
    }

    fn hold(&self, counter: usize, slot: Slot) {
        let mut slots = self.slots.borrow_mut();
        if let Some(place) = slots.get_mut(counter) {
            *place = slot;
            return;
        }
        let (mut more, at) = (self.more.borrow_mut(), counter - slots.len());
        if more.len() <= at {
            more.resize_with(at + 1, || None);
        }
        more[at] = slot;
    }

    /// The response is here, with `status`: every tracked entry counts a 4xx or a 5xx. Only the
    /// first call for a request counts. HAProxy counts before the rules on the response run.
    pub fn answered(&self, status: u16) {
        if !self.answered.replace(true) {
            let now = self.now();
            self.each(|e| count_status(e, status, now));
        }
    }

    /// A rule refused the request (`deny`, `tarpit`): the client's error, whatever the status.
    pub fn refused(&self) {
        if !self.answered.replace(true) {
            let now = self.now();
            self.each(|e| e.on_http_err(now));
        }
    }

    /// Whether an entry that is tracked counts bytes: such a one is told of a long transfer while that goes on.
    pub fn counts_bytes(&self) -> bool {
        use DataType::{BytesInCnt, BytesInRate, BytesOutCnt, BytesOutRate};
        let does = |table: &Arc<StickTable>| table.schema().data.iter().any(|(ty, _)| matches!(ty, BytesInCnt | BytesInRate | BytesOutCnt | BytesOutRate));
        (0..self.counters()).any(|counter| self.slot(counter, |table, _| does(table)) == Some(true))
    }

    /// So much has gone over the client connection for the request until now, from the client and to it
    /// (`None`: as before). The entries count what is new of it.
    pub fn moved_so_far(&self, up: Option<u64>, down: Option<u64>) {
        let [up, down] = [(&self.told[0], up), (&self.told[1], down)].map(|(told, all)| {
            let before = told.get();
            let all = all.unwrap_or(0).max(before);
            told.set(all);
            all - before
        });
        self.count_bytes(up, down);
    }

    /// These bytes went over the client connection.
    pub fn count_bytes(&self, bytes_in: u64, bytes_out: u64) {
        let now = self.now();
        self.each(|e| {
            if bytes_in > 0 {
                e.on_bytes_in(now, bytes_in);
            }
            if bytes_out > 0 {
                e.on_bytes_out(now, bytes_out);
            }
        });
    }

    /// Lets go of the tracked entries (`conn_cur`). Those of the connection stay with it.
    pub fn release(&self) {
        *self.slots.borrow_mut() = [None, None, None];
        self.more.borrow_mut().clear();
    }

    /// The named table. With no name, the only table, when there is exactly one.
    fn table(&self, name: Option<&str>) -> Option<&Arc<StickTable>> {
        match name {
            Some(n) => self.tables.get(n),
            None if self.tables.len() == 1 => self.tables.values().next(),
            None => None,
        }
    }

    /// The table an operation runs in, and the entry it addresses there (`None` inside: no
    /// entry). `None` when the operation fails: no such table, nothing tracked, or a tracked key
    /// that the other table cannot hold. `create` makes a missing key's entry.
    fn locate(&self, entry: Entry<'_>, table: Option<&str>, create: bool) -> Option<(Arc<StickTable>, Option<StickEntry>)> {
        match entry {
            Entry::Tracked(n) => {
                let (own, held) = self.slot(usize::from(n), |table, guard| (Arc::clone(table), StickEntry::clone(guard)))?;
                let Some(name) = table else {
                    return Some((own, Some(held)));
                };
                let other = self.tables.get(name)?;
                if Arc::ptr_eq(other, &own) {
                    return Some((own, Some(held)));
                }
                // HAProxy looks the key up in another table only when both have its key type and length.
                let (a, b) = (own.schema(), other.schema());
                if a.key_type != b.key_type || a.key_len != b.key_len {
                    return None;
                }
                let key = key_from_stored(a.key_type, held.key())?;
                let now = self.now();
                let found = other.lookup(&key).ok()?.filter(|e| is_live(e, now));
                Some((Arc::clone(other), found))
            }
            Entry::Key(sample) => {
                let t = self.table(table)?;
                let now = self.now();
                let found = with_key(t.schema().key_type, sample, |key| {
                    if create {
                        t.lookup_or_insert(key, now).ok()
                    } else {
                        t.lookup(key).ok().flatten().filter(|e| is_live(e, now))
                    }
                })
                .flatten();
                Some((Arc::clone(t), found))
            }
        }
    }

    /// Runs `f` on the tracked entry of `counter`, if there is one.
    fn with(&self, counter: u8, f: impl FnOnce(&TrackGuard) -> bool) -> bool {
        self.slot(usize::from(counter), |_, guard| f(guard)).unwrap_or(false)
    }

    /// `track-sc<n>`: as HAProxy's `http_action_track_sc`. The entry gets the counts of
    /// `stream_start_counters` (conn_cur, conn_cnt, conn_rate) and one HTTP request, and a
    /// response status counts its 4xx or 5xx at once.
    fn track(&self, counter: u8, table: Option<&str>, key: &Sample<'_>, status: Option<u16>) -> bool {
        let now = self.now();
        let i = usize::from(counter);
        if self.slot(i, |_, _| ()).is_some() {
            return false; // HAProxy: an already tracked counter is left alone
        }
        let Some(t) = self.table(table) else { return false };
        let Some(guard) = with_key(t.schema().key_type, key, |k| t.track(k, now).ok()).flatten() else {
            return false;
        };
        guard.on_conn(now);
        if self.http {
            guard.on_http_req(now);
        }
        if let Some(status) = status {
            count_status(&guard, status, now);
        }
        self.hold(i, Some((Arc::clone(t), guard)));
        true
    }

    fn apply(&self, req: StickRequest<'_>) -> bool {
        let now = self.now();
        match req {
            StickRequest::Track { counter, table, key, status } => self.track(counter, table, key, status),
            StickRequest::IncGpc { counter, index } => {
                self.with(counter, |g| g.inc_gpc(u32::from(index), now).is_some())
            }
            StickRequest::AddGpc { counter, index, value } => {
                self.with(counter, |g| g.add_gpc(u32::from(index), value, now))
            }
            StickRequest::SetGpt { counter, index, value } => {
                self.with(counter, |g| g.set_gpt(u32::from(index), value, now))
            }
        }
    }
}

/// Whether an entry is live at `now`: pinned by a tracked connection, or not yet expired.
pub(crate) fn is_live(entry: &StickEntry, now: u64) -> bool {
    entry.conn_cur() > 0 || entry.expire_at() > now
}

/// Milliseconds until the entry expires; 0 once it has.
fn left(entry: &StickEntry, now: u64) -> u64 {
    entry.expire_at().saturating_sub(now)
}

/// The value of `item` in an entry, or `Fail` when the table does not store it.
fn read_item(table: &StickTable, entry: &StickEntry, item: Item<'_>, now: u64) -> Found {
    let value = match item {
        Item::Data { name, index } => DataType::from_name(name)
            .and_then(|ty| entry.get_elem(ty, index, now))
            .map(|v| Sample::Int(i64::try_from(v.as_i128()).unwrap_or(i64::MAX))),
        Item::Key => Some(sample_of(table.schema().key_type, entry.key())),
        Item::Trackers => Some(Sample::Int(i64::from(entry.conn_cur()))),
        Item::Expire => Some(Sample::Int(i64::try_from(left(entry, now)).unwrap_or(i64::MAX))),
        Item::Idle => {
            // `table_idle`: the table's expire minus the time left on the entry.
            let life = u64::try_from(table.schema().expire.as_millis()).unwrap_or(u64::MAX);
            Some(Sample::Int(i64::try_from(life.saturating_sub(left(entry, now))).unwrap_or(i64::MAX)))
        }
        Item::Present => Some(Sample::Bool(true)),
    };
    value.map_or(Found::Fail, Found::Value)
}

/// A change to an entry. `inc_gpc` gives 0 when the table stores neither the counter nor its
/// rate (HAProxy's fetch succeeds with 0); `clr_gpc` and `updt_conn_cnt` fail when they cannot store.
fn change_item(entry: &StickEntry, change: Change, now: u64) -> Found {
    let value = match change {
        Change::IncGpc { index } => Some(entry.inc_gpc(index, now).unwrap_or(0)),
        Change::ClrGpc { index } => entry.take_gpc(index, now),
        Change::UpdtConnCnt => entry.updt_conn_cnt(now),
    };
    value.map_or(Found::Fail, |v| Found::Value(Sample::Int(i64::from(v))))
}

impl StickTables for StickState {
    fn act(&self, req: StickRequest<'_>) -> bool {
        self.apply(req)
    }

    fn read(&self, entry: Entry<'_>, table: Option<&str>, item: Item<'_>) -> Found {
        match self.locate(entry, table, false) {
            None => Found::Fail,
            Some((_, None)) => Found::Absent,
            Some((t, Some(e))) => read_item(&t, &e, item, self.now()),
        }
    }

    fn change(&self, entry: Entry<'_>, table: Option<&str>, change: Change) -> Found {
        match self.locate(entry, table, true) {
            None => Found::Fail,
            Some((_, None)) => Found::Absent,
            Some((_, Some(e))) => change_item(&e, change, self.now()),
        }
    }

    fn usage(&self, table: Option<&str>) -> Option<(usize, usize)> {
        let t = self.table(table)?;
        // HAProxy reports the configured size. `capacity()` is lower when the size is not a
        // multiple of the shard count, so it is not used here.
        let used = t.len();
        Some((used, t.schema().size.saturating_sub(used)))
    }
}
