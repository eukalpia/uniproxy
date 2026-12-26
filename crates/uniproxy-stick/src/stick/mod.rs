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
use crate::error::SchemaError;
use crate::log::UpdateLog;
use crate::freq::FreqCounter;
use crate::shard::Shard;
use self::engine::{is_expired, lock};
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use crate::error::{KeyError, StickError};
use crate::key::{Key, normalize};
use crate::schema::{Layout, TableSchema};

mod engine;
mod entry;
mod remote;
mod scan;

pub use remote::{RemoteUpdate, RemoteValue, UpdateRecord};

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

/// One shard of a table's rows.
type RowShard = Mutex<Shard<Arc<[u8]>, Row>>;

/// Shared state of a table. Every [`StickTable`] clone and [`StickEntry`] holds it.
pub(crate) struct Core {
    schema: TableSchema,
    layout: Layout,
    options: TableOptions,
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

/// What a table does beside its [`TableSchema`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TableOptions {
    /// Peers carry the rates of bytes in blocks of so many (HAProxy `brates-factor`). Here every byte is counted,
    /// in 64 bits; on the way to a peer a count has 32.
    pub byte_block: u32,
    /// An entry names its server by the address that it has, and not by its name (HAProxy `srvkey addr`).
    pub servers_by_address: bool,
}

impl Default for TableOptions {
    fn default() -> TableOptions {
        TableOptions { byte_block: 1, servers_by_address: false }
    }
}

/// A stick table: a schema plus shards of entries, shared by every thread.
#[derive(Clone)]
pub struct StickTable {
    core: Arc<Core>,
}

/// Minimum entries per shard for [`StickTable::new`]. Keeping small tables in fewer shards
/// prevents uneven hashing from evicting keys well below the table's nominal capacity.
const MIN_PER_SHARD: usize = 64;

impl StickTable {
    /// Builds a table with up to `4 * threads` shards (rounded to a power of two, and reduced
    /// so each shard holds at least 64 entries when `size` allows). Validates the schema.
    pub fn new(schema: TableSchema, threads: usize) -> Result<Self, SchemaError> {
        let mut shards = (4 * threads.max(1)).next_power_of_two();
        while shards > 1 && schema.size / shards < MIN_PER_SHARD {
            shards /= 2;
        }
        Self::with_shards(schema, shards)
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
            options: TableOptions::default(),
            schema,
        };
        Ok(Self {
            core: Arc::new(core),
        })
    }

    /// The same table with `options`, before anybody shares it.
    pub fn with_options(mut self, options: TableOptions) -> Self {
        if let Some(core) = Arc::get_mut(&mut self.core) {
            core.options = TableOptions { byte_block: options.byte_block.max(1), ..options };
        }
        self
    }

    /// What it does beside its schema.
    pub fn options(&self) -> TableOptions {
        self.core.options
    }

    /// Whether `ty[idx]` of an entry can be set to `value` ([`StickEntry::set`]).
    pub fn check_set(&self, ty: crate::DataType, idx: u32, value: &crate::Value) -> Result<(), StickError> {
        self.core.check_set(ty, idx, value)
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
    /// the expiry. An expired entry that has not been purged yet is returned as it is: prefer
    /// [`lookup_live`](Self::lookup_live) whenever expired entries must be treated as absent.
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

    /// The entry for `key` if it is present and live at `now`. Does not touch or create it, so
    /// it never refreshes the expiry. An expired, unpinned entry is removed lazily and reported
    /// absent; a pinned entry stays live past its expiry timestamp.
    pub fn lookup_live(&self, key: &Key<'_>, now: u64) -> Result<Option<StickEntry>, KeyError> {
        let key = self.normalize(key)?;
        let core = &*self.core;
        let mut shard = lock(core.shard_for(&key));
        let mut drop_hook = |r: &Row| core.unrecord(r);
        let Some(i) = shard.find(&key, now, &is_expired, &mut drop_hook) else {
            return Ok(None);
        };
        Ok(Some(StickEntry {
            table: self.clone(),
            row: Arc::clone(shard.value(i)),
        }))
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

/// A tracked connection. Dropping it decrements `conn_cur`. Derefs to [`StickEntry`], so the
/// per-stream writes (`on_conn`, `inc_gpc`, ...) apply to the tracked entry.
pub struct TrackGuard {
    entry: StickEntry,
}
