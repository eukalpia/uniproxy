//! Schema-driven stick table: HAProxy's data types, expiry, size limit with `nopurge`, the
//! peers update log, and the track handle.
//!
//! Concurrency. The table is split into shards by key hash, each a `Mutex` (see `shard.rs`).
//! Every write runs under its shard's lock: it finds or inserts the row, applies the data
//! change, touches the expiry, and records the change in the update log, in one critical
//! section. Atomics inside the row let readers run without the lock. The update log has
//! its own lock, taken inside a shard lock, so a peers table serialises its changes there.
//!
//! Layout. A row stores only the cells its schema configures (see [`crate::schema::Layout`]),
//! so a table of three counters holds three cells per row, not all 27 types.

use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::ops::Deref;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use crate::data::{DataType, StdType, Value};
use crate::error::SchemaError;
use crate::error::{KeyError, StickError};
use crate::filter::Filter;
use crate::freq::{FreqCounter, FreqSnapshot};
use crate::key::{Key, normalize};
use crate::log::UpdateLog;
use crate::schema::{CellKind, Layout, Place, TableSchema};
use crate::shard::{Lru, Shard};

/// One stored data cell.
pub(crate) enum Cell {
    Counter(AtomicU64),
    Rate(FreqCounter),
    Array(Box<[AtomicU64]>),
    RateArray(Box<[FreqCounter]>),
}

/// One entry of a table: its key, expiry, pin count, update id, and cells.
pub(crate) struct Row {
    key: Arc<[u8]>,
    /// Expiry instant (ms). An entry with `expire_at <= now` is expired.
    expire_at: AtomicU64,
    /// Live tracked connections. Non-zero pins the entry.
    conn_cur: AtomicU32,
    /// Update id of this row's record in the log (0 when it has none).
    upd: AtomicU64,
    cells: Box<[Cell]>,
}

impl Row {
    fn new(key: Arc<[u8]>, expire_at: u64, layout: &Layout) -> Self {
        let cells = layout
            .cells
            .iter()
            .map(|(_, kind)| match *kind {
                CellKind::Counter => Cell::Counter(AtomicU64::new(0)),
                CellKind::Rate { period_ms } => Cell::Rate(rate(period_ms)),
                CellKind::Array { len } => {
                    Cell::Array((0..len).map(|_| AtomicU64::new(0)).collect())
                }
                CellKind::RateArray { len, period_ms } => {
                    Cell::RateArray((0..len).map(|_| rate(period_ms)).collect())
                }
            })
            .collect();
        Self {
            key,
            expire_at: AtomicU64::new(expire_at),
            conn_cur: AtomicU32::new(0),
            upd: AtomicU64::new(0),
            cells,
        }
    }
}

fn rate(period_ms: u32) -> FreqCounter {
    FreqCounter::new(Duration::from_millis(u64::from(period_ms)))
}

impl Lru for Row {
    fn order(&self) -> u64 {
        self.expire_at.load(Ordering::Relaxed)
    }

    fn pinned(&self) -> bool {
        self.conn_cur.load(Ordering::Acquire) > 0
    }
}

fn is_expired(r: &Row, now: u64) -> bool {
    r.expire_at.load(Ordering::Relaxed) <= now
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One shard of a table's rows.
type RowShard = Mutex<Shard<Arc<[u8]>, Row>>;

/// Shared state of a table. Every [`StickTable`] clone and [`StickEntry`] holds it.
pub(crate) struct Core {
    schema: TableSchema,
    layout: Layout,
    key_len: usize,
    expire_ms: u64,
    per_shard_cap: usize,
    shards: Box<[RowShard]>,
    shard_mask: usize,
    hasher: RandomState,
    /// Last update id handed out (every local change takes one).
    ids: AtomicU64,
    /// Peers update log, present only when the schema says `peers`.
    log: Option<Mutex<UpdateLog>>,
    /// Shard where the next incremental purge starts.
    purge_cursor: AtomicUsize,
}

impl Core {
    fn shard_for(&self, key: &[u8]) -> &Mutex<Shard<Arc<[u8]>, Row>> {
        let h = self.hasher.hash_one(key) as usize;
        &self.shards[h & self.shard_mask]
    }

    /// Records that `row` changed. Call with the row's shard locked.
    fn record(&self, row: &Arc<Row>) {
        match &self.log {
            None => {
                self.ids.fetch_add(1, Ordering::AcqRel);
            }
            Some(log) => {
                // The id is taken under the log lock, so records enter the log in id order.
                let mut log = lock(log);
                let id = self.ids.fetch_add(1, Ordering::AcqRel) + 1;
                let old = row.upd.swap(id, Ordering::AcqRel);
                if old != 0 {
                    log.entries.remove(&old);
                }
                log.entries.insert(id, Arc::downgrade(row));
            }
        }
    }

    /// Drops `row`'s record when the row leaves its shard.
    fn unrecord(&self, row: &Row) {
        if let Some(log) = &self.log {
            let id = row.upd.swap(0, Ordering::AcqRel);
            if id != 0 {
                lock(log).entries.remove(&id);
            }
        }
    }

    /// Refreshes the expiry of `row` to `now + expire` and moves it in its shard.
    fn touch(&self, shard: &mut Shard<Arc<[u8]>, Row>, i: usize, now: u64) {
        shard
            .value(i)
            .expire_at
            .store(now.saturating_add(self.expire_ms), Ordering::Relaxed);
        shard.reposition(i);
        let row = Arc::clone(shard.value(i));
        self.record(&row);
    }

    /// Finds `key` in `shard` or inserts it, evicting as the schema allows. Does not touch.
    fn find_or_insert(
        &self,
        shard: &mut Shard<Arc<[u8]>, Row>,
        key: &Arc<[u8]>,
        now: u64,
    ) -> Option<usize> {
        let mut drop_hook = |r: &Row| self.unrecord(r);
        if let Some(i) = shard.find(key, now, &is_expired, &mut drop_hook) {
            return Some(i);
        }
        let room = shard.ensure_room(
            self.per_shard_cap,
            now,
            self.schema.nopurge,
            &is_expired,
            &|r, now| self.refresh(r, now),
            &mut drop_hook,
        );
        if !room {
            return None;
        }
        let expire_at = now.saturating_add(self.expire_ms);
        Some(shard.insert(
            Arc::clone(key),
            Row::new(Arc::clone(key), expire_at, &self.layout),
        ))
    }

    /// Requeue of a pinned expired row: it gets a new expiry, as HAProxy does for entries in use.
    fn refresh(&self, r: &Row, now: u64) -> bool {
        r.expire_at
            .store(now.saturating_add(self.expire_ms), Ordering::Relaxed);
        true
    }

    /// Where `ty` is read from, with HAProxy's fallbacks: `gpc0` reads `gpc[0]` when the table
    /// has a `gpc` array and no `gpc0`, and likewise for `gpc1`, `gpc0_rate`, `gpc1_rate`, `gpt0`.
    fn resolve(&self, ty: DataType, idx: u32) -> Option<(DataType, u32)> {
        if self.layout.has(ty) {
            return Some((ty, idx));
        }
        let fallback = match ty {
            DataType::Gpc0 => (DataType::Gpc, 0),
            DataType::Gpc1 => (DataType::Gpc, 1),
            DataType::Gpc0Rate => (DataType::GpcRate, 0),
            DataType::Gpc1Rate => (DataType::GpcRate, 1),
            DataType::Gpt0 => (DataType::Gpt, 0),
            _ => return None,
        };
        self.layout.has(fallback.0).then_some(fallback)
    }

    /// The cell for `ty` element `idx`, if the table stores it.
    fn cell<'a>(&self, row: &'a Row, ty: DataType) -> Option<&'a Cell> {
        match self.layout.place(ty)? {
            Place::Cell(c) => row.cells.get(usize::from(c)),
            Place::ConnCur => None,
        }
    }

    fn read(&self, row: &Row, ty: DataType, idx: u32, now: u64) -> Option<Value> {
        if ty == DataType::ConnCur {
            return (idx == 0 && self.layout.has(ty))
                .then(|| Value::Uint(row.conn_cur.load(Ordering::Acquire)));
        }
        let (ty, idx) = self.resolve(ty, idx)?;
        let cell = self.cell(row, ty)?;
        let std = ty.std_type();
        match cell {
            Cell::Counter(a) if idx == 0 => Some(encode(std, a.load(Ordering::Relaxed))),
            Cell::Rate(f) if idx == 0 => Some(Value::Uint(f.read_rate(now))),
            Cell::Array(arr) => arr
                .get(idx as usize)
                .map(|a| encode(std, a.load(Ordering::Relaxed))),
            Cell::RateArray(arr) => arr.get(idx as usize).map(|f| Value::Uint(f.read_rate(now))),
            _ => None,
        }
    }

    /// Check that `ty[idx]` names a cell of this table (the caller then writes it).
    fn check_index(&self, ty: DataType, idx: u32) -> Result<(), StickError> {
        let Some((ty, idx)) = self.resolve(ty, idx) else {
            return Err(StickError::NoData(ty));
        };
        let len = match self.layout.place(ty) {
            Some(Place::Cell(c)) => match self.layout.cells[usize::from(c)].1 {
                CellKind::Counter | CellKind::Rate { .. } => 1,
                CellKind::Array { len } | CellKind::RateArray { len, .. } => len,
            },
            _ => return Err(StickError::NoData(ty)),
        };
        if idx >= len {
            return Err(StickError::BadIndex(ty));
        }
        Ok(())
    }

    /// Adds `n` to the counter `cnt` and the rate `rate` of a row, if the table has them.
    fn bump(&self, row: &Row, now: u64, cnt: DataType, rate_ty: DataType, n: u64) {
        if let Some(Cell::Counter(a)) = self.cell(row, cnt) {
            a.fetch_add(n, Ordering::Relaxed);
        }
        if let Some(Cell::Rate(f)) = self.cell(row, rate_ty) {
            f.add(now, n);
        }
    }

    /// Applies one value a peer sent. Returns `false` when the table does not store it.
    fn apply_remote(&self, row: &Row, u: &RemoteUpdate) {
        if u.ty.is_local() {
            return;
        }
        let Some(Place::Cell(c)) = self.layout.place(u.ty) else {
            return;
        };
        let idx = u.index as usize;
        match (&row.cells[usize::from(c)], u.value) {
            (Cell::Counter(a), RemoteValue::Scalar(v)) if idx == 0 => a.store(v, Ordering::Relaxed),
            (Cell::Rate(f), RemoteValue::Freq(s)) if idx == 0 => f.set_snapshot(s),
            (Cell::Array(arr), RemoteValue::Scalar(v)) => {
                if let Some(a) = arr.get(idx) {
                    a.store(v, Ordering::Relaxed);
                }
            }
            (Cell::RateArray(arr), RemoteValue::Freq(s)) => {
                if let Some(f) = arr.get(idx) {
                    f.set_snapshot(s);
                }
            }
            _ => {}
        }
    }
}

/// Encodes a stored integer as the value of its class.
fn encode(std: StdType, raw: u64) -> Value {
    match std {
        StdType::Sint => Value::Sint(raw as u32 as i32),
        StdType::Ull => Value::Ull(raw),
        _ => Value::Uint(raw as u32),
    }
}

/// A stick table: a schema plus shards of entries, shared by every thread.
#[derive(Clone)]
pub struct StickTable {
    core: Arc<Core>,
}

impl StickTable {
    /// Builds a table with `4 * threads` shards (rounded to a power of two, and never more
    /// than `size`). Validates the schema.
    pub fn new(schema: TableSchema, threads: usize) -> Result<Self, SchemaError> {
        Self::with_shards(schema, 4 * threads.max(1))
    }

    /// Builds a table with `shards` shards (rounded down to a power of two, and never more
    /// than `size`). Validates the schema.
    pub fn with_shards(schema: TableSchema, shards: usize) -> Result<Self, SchemaError> {
        let layout = schema.build_layout()?;
        let mut n = shards.max(1).next_power_of_two();
        while n > schema.size {
            n /= 2;
        }
        let per_shard_cap = schema.size / n;
        let shards: Box<[RowShard]> = (0..n).map(|_| Mutex::new(Shard::new())).collect();
        let key_len = schema.effective_key_len();
        let expire_ms = u64::try_from(schema.expire.as_millis()).unwrap_or(u64::MAX);
        let log = schema.peers.then(|| Mutex::new(UpdateLog::default()));
        let core = Core {
            key_len,
            expire_ms,
            per_shard_cap,
            shard_mask: shards.len() - 1,
            shards,
            hasher: RandomState::new(),
            ids: AtomicU64::new(0),
            log,
            purge_cursor: AtomicUsize::new(0),
            layout,
            schema,
        };
        Ok(Self {
            core: Arc::new(core),
        })
    }

    /// The schema this table was built from.
    pub fn schema(&self) -> &TableSchema {
        &self.core.schema
    }

    /// Number of shards.
    pub fn shards(&self) -> usize {
        self.core.shards.len()
    }

    /// Upper bound on entries. Never exceeded.
    pub fn capacity(&self) -> usize {
        self.core.per_shard_cap * self.core.shards.len()
    }

    /// Current number of entries (takes every shard lock in turn).
    pub fn len(&self) -> usize {
        self.core.shards.iter().map(|m| lock(m).len()).sum()
    }

    /// Whether the table holds no entries.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn normalize(&self, key: &Key<'_>) -> Result<Arc<[u8]>, KeyError> {
        normalize(self.core.schema.key_type, self.core.key_len, key)
    }

    /// Starts tracking one connection on `key`: `conn_cur` goes up until the guard drops. The
    /// guard pins the entry, so it is not evicted or purged while the connection lives.
    /// Creates the entry if needed and refreshes its expiry.
    pub fn track(&self, key: &Key<'_>, now: u64) -> Result<TrackGuard, StickError> {
        let key = self.normalize(key)?;
        let mut shard = lock(self.core.shard_for(&key));
        let i = self
            .core
            .find_or_insert(&mut shard, &key, now)
            .ok_or(StickError::Full)?;
        self.core.touch(&mut shard, i, now);
        let row = Arc::clone(shard.value(i));
        row.conn_cur.fetch_add(1, Ordering::AcqRel);
        Ok(TrackGuard {
            entry: StickEntry {
                table: self.clone(),
                row,
            },
        })
    }

    /// The entry for `key`, created if needed. Refreshes its expiry, but does not pin it.
    pub fn lookup_or_insert(&self, key: &Key<'_>, now: u64) -> Result<StickEntry, StickError> {
        let key = self.normalize(key)?;
        let mut shard = lock(self.core.shard_for(&key));
        let i = self
            .core
            .find_or_insert(&mut shard, &key, now)
            .ok_or(StickError::Full)?;
        self.core.touch(&mut shard, i, now);
        Ok(StickEntry {
            table: self.clone(),
            row: Arc::clone(shard.value(i)),
        })
    }

    /// The entry for `key` if it is present. Does not touch or create it, so it never refreshes
    /// the expiry. An expired entry that has not been purged yet is returned as it is: compare
    /// [`StickEntry::expire_at`] with `now` if that matters.
    pub fn lookup(&self, key: &Key<'_>) -> Result<Option<StickEntry>, KeyError> {
        let key = self.normalize(key)?;
        let shard = lock(self.core.shard_for(&key));
        let Some(i) = shard.find_index(&key) else {
            return Ok(None);
        };
        Ok(Some(StickEntry {
            table: self.clone(),
            row: Arc::clone(shard.value(i)),
        }))
    }

    /// Applies a peer's update to `key`. The entry is created if needed (`false` if the
    /// table is full and cannot make room). `expire` is the peer's remaining lifetime
    /// (relative to `now`), or the table's expiry when `None`. Peer updates are not logged,
    /// so a node never relays what it received. `conn_cur` is never applied.
    pub fn set_remote(
        &self,
        key: &Key<'_>,
        now: u64,
        expire: Option<Duration>,
        updates: &[RemoteUpdate],
    ) -> Result<bool, StickError> {
        let key = self.normalize(key)?;
        let core = &*self.core;
        let mut shard = lock(core.shard_for(&key));
        let mut drop_hook = |r: &Row| core.unrecord(r);
        let i = match shard.find(&key, now, &is_expired, &mut drop_hook) {
            Some(i) => i,
            None => {
                let room = shard.ensure_room(
                    core.per_shard_cap,
                    now,
                    core.schema.nopurge,
                    &is_expired,
                    &|r, now| core.refresh(r, now),
                    &mut drop_hook,
                );
                if !room {
                    return Ok(false);
                }
                let expire_at = now.saturating_add(core.expire_ms);
                shard.insert(
                    Arc::clone(&key),
                    Row::new(Arc::clone(&key), expire_at, &core.layout),
                )
            }
        };
        for u in updates {
            core.apply_remote(shard.value(i), u);
        }
        let ms = expire.map_or(core.expire_ms, |d| {
            u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
        });
        shard
            .value(i)
            .expire_at
            .store(now.saturating_add(ms), Ordering::Relaxed);
        shard.reposition(i);
        Ok(true)
    }

    /// Removes every entry, pinned ones included. A guard that outlives the removal still
    /// decrements its (detached) entry, which is harmless. Returns how many there were.
    pub fn clear(&self) -> usize {
        let core = &*self.core;
        core.shards
            .iter()
            .map(|m| {
                let mut shard = lock(m);
                shard.clear(&mut |r: &Row| core.unrecord(r))
            })
            .sum()
    }

    /// Removes the entry for `key`, pinned or not (see [`clear`](Self::clear)). Returns whether
    /// there was one.
    pub fn clear_key(&self, key: &Key<'_>) -> Result<bool, KeyError> {
        let key = self.normalize(key)?;
        let core = &*self.core;
        let mut shard = lock(core.shard_for(&key));
        let Some(i) = shard.find_index(&key) else {
            return Ok(false);
        };
        shard.remove(i, &mut |r: &Row| core.unrecord(r));
        Ok(true)
    }

    /// Removes every expired, unpinned entry. Locks one shard at a time.
    pub fn purge(&self, now: u64) -> usize {
        let core = &*self.core;
        core.shards
            .iter()
            .map(|m| {
                let mut shard = lock(m);
                shard.purge(
                    usize::MAX,
                    now,
                    &is_expired,
                    &|r, now| core.refresh(r, now),
                    &mut |r: &Row| core.unrecord(r),
                )
            })
            .sum()
    }

    /// Incremental purge: removes at most `budget` expired entries, starting where the last
    /// call stopped, so the cost of one call is bounded.
    pub fn purge_some(&self, now: u64, budget: usize) -> usize {
        let core = &*self.core;
        let n = core.shards.len();
        let start = core.purge_cursor.load(Ordering::Relaxed) % n;
        let mut removed = 0;
        let mut at = start;
        for step in 0..n {
            if removed >= budget {
                break;
            }
            at = (start + step) % n;
            let mut shard = lock(&core.shards[at]);
            removed += shard.purge(
                budget - removed,
                now,
                &is_expired,
                &|r, now| core.refresh(r, now),
                &mut |r: &Row| core.unrecord(r),
            );
        }
        // Stay on the shard that used up the budget, otherwise move on.
        let next = if removed >= budget { at } else { (at + 1) % n };
        core.purge_cursor.store(next, Ordering::Relaxed);
        removed
    }

    /// Every entry that matches `filter` at `now`. Scans the table, so use it for operator
    /// commands (`show table`), not on the hot path.
    pub fn entries_matching(&self, filter: &Filter, now: u64) -> Vec<StickEntry> {
        let mut out = Vec::new();
        for m in self.core.shards.iter() {
            let shard = lock(m);
            for (_, row) in shard.iter() {
                let e = StickEntry {
                    table: self.clone(),
                    row: Arc::clone(row),
                };
                if filter.matches(&e, now) {
                    out.push(e);
                }
            }
        }
        out
    }

    /// Local changes with an id greater than `after`, in id order, one per key (its latest
    /// change). Empty for a table without `peers`. Bounded by the table size. Pass `0` for
    /// all of them.
    pub fn updates_since(&self, after: u64) -> std::vec::IntoIter<UpdateRecord> {
        let Some(log) = &self.core.log else {
            return Vec::new().into_iter();
        };
        let log = lock(log);
        let records: Vec<UpdateRecord> = log
            .entries
            .range((std::ops::Bound::Excluded(after), std::ops::Bound::Unbounded))
            .filter_map(|(&id, weak): (&u64, &Weak<Row>)| {
                let row = weak.upgrade()?;
                Some(UpdateRecord {
                    id,
                    entry: StickEntry {
                        table: self.clone(),
                        row,
                    },
                })
            })
            .collect();
        records.into_iter()
    }

    /// Every record in the update log, in id order (`updates_since(0)`).
    pub fn all_updates(&self) -> std::vec::IntoIter<UpdateRecord> {
        self.updates_since(0)
    }

    /// The last update id handed out. Ids are per table, start at 1, and increase by one for
    /// each local change, whether or not the table keeps a log.
    pub fn localupdate(&self) -> u64 {
        self.core.ids.load(Ordering::Acquire)
    }

    /// Number of records in the update log (0 without `peers`).
    pub fn update_log_len(&self) -> usize {
        self.core.log.as_ref().map_or(0, |l| lock(l).entries.len())
    }
}

/// A value a peer sent for one data type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteValue {
    /// A counter, or an element of a counter array.
    Scalar(u64),
    /// A frequency counter (`*_rate`, `gpc_rate`), with its bucket state.
    Freq(FreqSnapshot),
}

/// One value of a peer update: the data type, the element index for arrays (0 for
/// scalars), and the value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RemoteUpdate {
    /// The data type.
    pub ty: DataType,
    /// Element index (arrays), 0 for scalars.
    pub index: u32,
    /// The value.
    pub value: RemoteValue,
}

/// One record of the update log.
#[derive(Debug, Clone)]
pub struct UpdateRecord {
    /// The update id.
    pub id: u64,
    /// The entry that changed under this id.
    pub entry: StickEntry,
}

impl std::fmt::Debug for StickEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StickEntry")
            .field("key", &self.row.key)
            .finish_non_exhaustive()
    }
}

/// A handle to an entry: its key, its values, and the writes a stream or a check applies to it.
///
/// Writes lock the entry's shard, touch the expiry, and record the change for peers. A
/// handle to an entry that has since been removed (cleared, or evicted without a pin) reads
/// its last values, and its writes are dropped.
#[derive(Clone)]
pub struct StickEntry {
    table: StickTable,
    row: Arc<Row>,
}

impl StickEntry {
    /// The normalised key bytes, as stored (padded to the key length).
    pub fn key(&self) -> &[u8] {
        &self.row.key
    }

    /// Expiry instant in milliseconds on the caller's clock.
    pub fn expire_at(&self) -> u64 {
        self.row.expire_at.load(Ordering::Relaxed)
    }

    /// Tracked connections on this entry.
    pub fn conn_cur(&self) -> u32 {
        self.row.conn_cur.load(Ordering::Acquire)
    }

    /// Value of `ty` at `now`. Rates are computed at `now`. `None` if the table does not store
    /// the type. Gpc0, gpc1, gpc0_rate, gpc1_rate and gpt0 fall back to their array elements.
    pub fn get(&self, ty: DataType, now: u64) -> Option<Value> {
        self.get_elem(ty, 0, now)
    }

    /// Value of element `idx` of `ty` at `now`.
    pub fn get_elem(&self, ty: DataType, idx: u32, now: u64) -> Option<Value> {
        self.table.core.read(&self.row, ty, idx, now)
    }

    /// Value of a type named as in the configuration, with an optional index: `conn_cnt`,
    /// `gpc(1)`, `gpt(2)`.
    pub fn get_by_name(&self, name: &str, now: u64) -> Option<Value> {
        let (ty, idx) = parse_field(name)?;
        self.get_elem(ty, idx, now)
    }

    /// Every stored value at `now`, as `(type, element index, value)`, in layout order.
    pub fn snapshot(&self, now: u64) -> Vec<(DataType, u32, Value)> {
        let core = &self.table.core;
        let mut out = Vec::new();
        if core.layout.has(DataType::ConnCur) {
            out.push((DataType::ConnCur, 0, Value::Uint(self.conn_cur())));
        }
        for (ty, kind) in &core.layout.cells {
            let len = match *kind {
                CellKind::Counter | CellKind::Rate { .. } => 1,
                CellKind::Array { len } | CellKind::RateArray { len, .. } => len,
            };
            for idx in 0..len {
                if let Some(v) = core.read(&self.row, *ty, idx, now) {
                    out.push((*ty, idx, v));
                }
            }
        }
        out
    }

    /// Runs `f` under the entry's shard lock, touches the entry, and returns `Some` if the
    /// entry is still in its table.
    fn write<R>(&self, now: u64, f: impl FnOnce(&Row, &Core) -> R) -> Option<R> {
        let core = &*self.table.core;
        let mut shard = lock(core.shard_for(&self.row.key));
        let i = shard.find_index(&self.row.key)?;
        if !Arc::ptr_eq(shard.value(i), &self.row) {
            return None;
        }
        let r = f(&self.row, core);
        core.touch(&mut shard, i, now);
        Some(r)
    }

    /// Refreshes the entry's expiry as a local update (HAProxy's `stktable_touch_local`).
    /// Returns `false` if the entry has left its table. Reads do not call this.
    pub fn touch(&self, now: u64) -> bool {
        self.write(now, |_, _| ()).is_some()
    }

    /// A connection was accepted: `conn_cnt` and `conn_rate` count it.
    pub fn on_conn(&self, now: u64) {
        self.write(now, |r, c| {
            c.bump(r, now, DataType::ConnCnt, DataType::ConnRate, 1)
        });
    }

    /// A session was accepted: `sess_cnt` and `sess_rate` count it.
    pub fn on_sess(&self, now: u64) {
        self.write(now, |r, c| {
            c.bump(r, now, DataType::SessCnt, DataType::SessRate, 1)
        });
    }

    /// An HTTP request was seen: `http_req_cnt` and `http_req_rate` count it.
    pub fn on_http_req(&self, now: u64) {
        self.write(now, |r, c| {
            c.bump(r, now, DataType::HttpReqCnt, DataType::HttpReqRate, 1)
        });
    }

    /// An HTTP error response (4xx) was sent: `http_err_cnt` and `http_err_rate` count it.
    pub fn on_http_err(&self, now: u64) {
        self.write(now, |r, c| {
            c.bump(r, now, DataType::HttpErrCnt, DataType::HttpErrRate, 1)
        });
    }

    /// A server failed the request (5xx): `http_fail_cnt` and `http_fail_rate` count it.
    pub fn on_http_fail(&self, now: u64) {
        self.write(now, |r, c| {
            c.bump(r, now, DataType::HttpFailCnt, DataType::HttpFailRate, 1)
        });
    }

    /// `n` bytes were received from the client: `bytes_in_cnt` and `bytes_in_rate` add them.
    pub fn on_bytes_in(&self, now: u64, n: u64) {
        self.write(now, |r, c| {
            c.bump(r, now, DataType::BytesInCnt, DataType::BytesInRate, n)
        });
    }

    /// `n` bytes were sent to the client: `bytes_out_cnt` and `bytes_out_rate` add them.
    pub fn on_bytes_out(&self, now: u64, n: u64) {
        self.write(now, |r, c| {
            c.bump(r, now, DataType::BytesOutCnt, DataType::BytesOutRate, n)
        });
    }

    /// A front-end glitch: `glitch_cnt` and `glitch_rate` count it.
    pub fn on_glitch(&self, now: u64) {
        self.write(now, |r, c| {
            c.bump(r, now, DataType::GlitchCnt, DataType::GlitchRate, 1)
        });
    }

    /// Increments general purpose counter `idx` (gpc0, gpc1, or `gpc[idx]`) and its rate.
    /// Returns the new value, or `None` if the table does not store that counter or the
    /// entry is gone.
    pub fn inc_gpc(&self, idx: u32, now: u64) -> Option<u32> {
        self.write(now, |r, c| {
            let (cnt, rate_ty, j) = gpc_target(c, idx)?;
            let v = counter_at(r, c, cnt, j)?.fetch_add(1, Ordering::AcqRel) + 1;
            if let Some(f) = rate_at(r, c, rate_ty, j) {
                f.add(now, 1);
            }
            Some(v as u32)
        })
        .flatten()
    }

    /// Sets general purpose counter `idx` to 0. Its rate is kept. Returns whether the table
    /// stores it.
    pub fn clr_gpc(&self, idx: u32, now: u64) -> bool {
        self.write(now, |r, c| {
            let (cnt, _, j) = match gpc_target(c, idx) {
                Some(t) => t,
                None => return false,
            };
            match counter_at(r, c, cnt, j) {
                Some(a) => {
                    a.store(0, Ordering::Release);
                    true
                }
                None => false,
            }
        })
        .unwrap_or(false)
    }

    /// Sets general purpose tag `idx` (gpt0, or `gpt[idx]`) to `value`. Returns whether the
    /// table stores it.
    pub fn set_gpt(&self, idx: u32, value: u32, now: u64) -> bool {
        self.write(now, |r, c| {
            let ty = if c.layout.has(DataType::Gpt) {
                DataType::Gpt
            } else {
                DataType::Gpt0
            };
            match counter_at(r, c, ty, idx) {
                Some(a) => {
                    a.store(u64::from(value), Ordering::Release);
                    true
                }
                None => false,
            }
        })
        .unwrap_or(false)
    }

    /// Sets `ty[idx]` to `value`, for the runtime `set table ... data.<type>`. Rates and
    /// `server_key` cannot be set.
    pub fn set(&self, ty: DataType, idx: u32, value: Value, now: u64) -> Result<(), StickError> {
        if ty.is_rate() || ty.is_local() {
            return Err(StickError::NotSettable(ty));
        }
        if ty == DataType::ServerKey {
            return Err(StickError::NoData(ty));
        }
        let core = &*self.table.core;
        core.check_index(ty, idx)?;
        if !value.matches(ty.std_type()) {
            return Err(StickError::BadValue(ty));
        }
        let raw: u64 = match value {
            Value::Sint(v) => u64::from(v as u32),
            Value::Uint(v) => u64::from(v),
            Value::Ull(v) => v,
        };
        let (rty, j) = core.resolve(ty, idx).ok_or(StickError::NoData(ty))?;
        self.write(now, |r, c| {
            if let Some(a) = counter_at(r, c, rty, j) {
                a.store(raw, Ordering::Release);
            }
        });
        Ok(())
    }

    /// [`set`](Self::set) by configuration name, with an optional index (`conn_cnt`,
    /// `gpc(1)`).
    pub fn set_by_name(&self, name: &str, value: Value, now: u64) -> Result<(), StickError> {
        let (ty, idx) = parse_field(name).ok_or(StickError::NoData(DataType::ServerKey))?;
        self.set(ty, idx, value, now)
    }
}

/// `(counter type, rate type, element)` of general purpose counter `idx`.
fn gpc_target(c: &Core, idx: u32) -> Option<(DataType, DataType, u32)> {
    if c.layout.has(DataType::Gpc) {
        return Some((DataType::Gpc, DataType::GpcRate, idx));
    }
    match idx {
        0 => Some((DataType::Gpc0, DataType::Gpc0Rate, 0)),
        1 => Some((DataType::Gpc1, DataType::Gpc1Rate, 0)),
        _ => None,
    }
}

/// The counter `ty[idx]` of `r`, with the fallbacks of [`Core::resolve`].
fn counter_at<'a>(r: &'a Row, c: &Core, ty: DataType, idx: u32) -> Option<&'a AtomicU64> {
    let (ty, idx) = c.resolve(ty, idx)?;
    match c.cell(r, ty)? {
        Cell::Counter(a) if idx == 0 => Some(a),
        Cell::Array(arr) => arr.get(idx as usize),
        _ => None,
    }
}

/// The rate `ty[idx]` of `r`, with the fallbacks of [`Core::resolve`].
fn rate_at<'a>(r: &'a Row, c: &Core, ty: DataType, idx: u32) -> Option<&'a FreqCounter> {
    let (ty, idx) = c.resolve(ty, idx)?;
    match c.cell(r, ty)? {
        Cell::Rate(f) if idx == 0 => Some(f),
        Cell::RateArray(arr) => arr.get(idx as usize),
        _ => None,
    }
}

/// `name` or `name(index)` to `(type, index)`.
fn parse_field(name: &str) -> Option<(DataType, u32)> {
    match name.split_once('(') {
        Some((base, tail)) => {
            let idx = tail.strip_suffix(')')?.parse().ok()?;
            Some((DataType::from_name(base)?, idx))
        }
        None => Some((DataType::from_name(name)?, 0)),
    }
}

impl std::fmt::Debug for TrackGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrackGuard")
            .field("entry", &self.entry)
            .finish()
    }
}

/// A tracked connection. Dropping it decrements `conn_cur`. Derefs to [`StickEntry`], so the
/// per-stream writes (`on_conn`, `inc_gpc`, ...) apply to the tracked entry.
pub struct TrackGuard {
    entry: StickEntry,
}

impl Deref for TrackGuard {
    type Target = StickEntry;

    fn deref(&self) -> &StickEntry {
        &self.entry
    }
}

impl Drop for TrackGuard {
    fn drop(&mut self) {
        self.entry.row.conn_cur.fetch_sub(1, Ordering::AcqRel);
    }
}
