//! The table's internal state: a row's cells, the shard lookup and insertion, the expiry and the
//! update log, and reads and writes of a cell with its index fallbacks.

use std::hash::BuildHasher;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use crate::error::StickError;
use crate::freq::{FreqCounter, FreqSnapshot};
use crate::data::{DataType, StdType, Value};
use crate::schema::{CellKind, Layout, Place};
use crate::shard::{Lru, Shard};
use super::{Cell, Core, Row};

impl Row {
    pub(super) fn new(key: Arc<[u8]>, expire_at: u64, layout: &Layout) -> Self {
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

pub(super) fn is_expired(r: &Row, now: u64) -> bool {
    r.expire_at.load(Ordering::Relaxed) <= now
}

pub(super) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Core {
    pub(super) fn shard_for(&self, key: &[u8]) -> &Mutex<Shard<Arc<[u8]>, Row>> {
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
    pub(super) fn unrecord(&self, row: &Row) {
        if let Some(log) = &self.log {
            let id = row.upd.swap(0, Ordering::AcqRel);
            if id != 0 {
                lock(log).entries.remove(&id);
            }
        }
    }

    /// Refreshes the expiry of `row` to `now + expire` and moves it in its shard.
    pub(super) fn touch(&self, shard: &mut Shard<Arc<[u8]>, Row>, i: usize, now: u64) {
        shard
            .value(i)
            .expire_at
            .store(now.saturating_add(self.expire_ms), Ordering::Relaxed);
        shard.reposition(i);
        let row = Arc::clone(shard.value(i));
        self.record(&row);
    }

    /// Finds `key` in `shard` or inserts it, evicting as the schema allows. Does not touch.
    pub(super) fn find_or_insert(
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
    pub(super) fn refresh(&self, r: &Row, now: u64) -> bool {
        r.expire_at
            .store(now.saturating_add(self.expire_ms), Ordering::Relaxed);
        true
    }

    /// Where `ty` is read from, with HAProxy's fallbacks: `gpc0` reads `gpc[0]` when the table
    /// has a `gpc` array and no `gpc0`, and likewise for `gpc1`, `gpc0_rate`, `gpc1_rate`, `gpt0`.
    pub(super) fn resolve(&self, ty: DataType, idx: u32) -> Option<(DataType, u32)> {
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
    pub(super) fn cell<'a>(&self, row: &'a Row, ty: DataType) -> Option<&'a Cell> {
        match self.layout.place(ty)? {
            Place::Cell(c) => row.cells.get(usize::from(c)),
            Place::ConnCur => None,
        }
    }

    /// The stored state of a rate counter (bucket start and counts), for peers. Rates are
    /// not computed here: a peer needs the buckets to compute them on its side.
    pub(super) fn read_freq(&self, row: &Row, ty: DataType, idx: u32) -> Option<FreqSnapshot> {
        let (ty, idx) = self.resolve(ty, idx)?;
        match self.cell(row, ty)? {
            Cell::Rate(f) if idx == 0 => Some(f.snapshot_in(self.block_of(ty))),
            Cell::RateArray(arr) => arr.get(idx as usize).map(|f| f.snapshot()),
            _ => None,
        }
    }

    /// How many of `ty` a peer takes for one ([`TableOptions::byte_block`]).
    pub(super) fn block_of(&self, ty: DataType) -> u32 {
        if matches!(ty, DataType::BytesInRate | DataType::BytesOutRate) { self.options.byte_block } else { 1 }
    }

    pub(super) fn read(&self, row: &Row, ty: DataType, idx: u32, now: u64) -> Option<Value> {
        if ty == DataType::ConnCur {
            return (idx == 0 && self.layout.has(ty))
                .then(|| Value::Uint(row.conn_cur.load(Ordering::Acquire)));
        }
        let (ty, idx) = self.resolve(ty, idx)?;
        let cell = self.cell(row, ty)?;
        let std = ty.std_type();
        match cell {
            Cell::Counter(a) if idx == 0 => Some(encode(std, a.load(Ordering::Relaxed))),
            Cell::Rate(f) if idx == 0 => {
                let rate = f.read_wide_rate(now);
                Some(u32::try_from(rate).map_or(Value::Ull(rate), Value::Uint))
            }
            Cell::Array(arr) => arr
                .get(idx as usize)
                .map(|a| encode(std, a.load(Ordering::Relaxed))),
            Cell::RateArray(arr) => arr.get(idx as usize).map(|f| Value::Uint(f.read_rate(now))),
            _ => None,
        }
    }

    /// Check that `ty[idx]` names a cell of this table (the caller then writes it).
    pub(super) fn check_index(&self, ty: DataType, idx: u32) -> Result<(), StickError> {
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

    /// Whether `ty[idx]` addresses an existing cell in this table.
    pub(super) fn has_index(&self, ty: DataType, idx: u32) -> bool {
        self.check_index(ty, idx).is_ok()
    }

    /// Whether `ty[idx]` can be set to `value`.
    pub(super) fn check_set(&self, ty: DataType, idx: u32, value: &Value) -> Result<(), StickError> {
        if ty.is_rate() || ty.is_local() {
            return Err(StickError::NotSettable(ty));
        }
        if ty == DataType::ServerKey {
            return Err(StickError::NoData(ty));
        }
        self.check_index(ty, idx)?;
        if value.matches(ty.std_type()) { Ok(()) } else { Err(StickError::BadValue(ty)) }
    }

    /// Adds `n` to the counter `cnt` and the rate `rate` of a row, if the table has them.
    pub(super) fn bump(&self, row: &Row, now: u64, cnt: DataType, rate_ty: DataType, n: u64) {
        if let Some(Cell::Counter(a)) = self.cell(row, cnt) {
            a.fetch_add(n, Ordering::Relaxed);
        }
        if let Some(Cell::Rate(f)) = self.cell(row, rate_ty) {
            f.add(now, n);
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
