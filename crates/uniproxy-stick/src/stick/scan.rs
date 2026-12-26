//! Whole-table operations: clearing and purging entries, scanning them by a filter, and reading the
//! update log.

use std::sync::atomic::Ordering;
use crate::error::KeyError;
use crate::filter::Filter;
use crate::shard::Lru as _;
use super::Row;
use super::remote::UpdateRecord;
use std::sync::{Arc, Weak};
use crate::key::Key;
use super::engine::{is_expired, lock};
use super::{StickEntry, StickTable};

impl StickTable {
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
                shard
                    .purge(
                        usize::MAX,
                        now,
                        &is_expired,
                        &|r, now| core.refresh(r, now),
                        &mut |r: &Row| core.unrecord(r),
                    )
                    .0
            })
            .sum()
    }

    /// Incremental purge: inspects at most `budget` expired entries across shards, starting where
    /// the last call stopped, so the cost of one call is bounded even when entries are pinned.
    pub fn purge_some(&self, now: u64, budget: usize) -> usize {
        let core = &*self.core;
        let n = core.shards.len();
        let start = core.purge_cursor.load(Ordering::Relaxed) % n;
        let mut removed = 0;
        let mut inspected = 0;
        let mut at = start;
        for step in 0..n {
            if inspected >= budget {
                break;
            }
            at = (start + step) % n;
            let mut shard = lock(&core.shards[at]);
            let (got, seen) = shard.purge(
                budget - inspected,
                now,
                &is_expired,
                &|r, now| core.refresh(r, now),
                &mut |r: &Row| core.unrecord(r),
            );
            removed += got;
            inspected += seen;
        }
        // Stay on a shard that still has removable entries; otherwise move on so a shard full
        // of pinned entries does not starve the others.
        let next = if inspected >= budget && removed > 0 { at } else { (at + 1) % n };
        core.purge_cursor.store(next, Ordering::Relaxed);
        removed
    }

    /// Every live entry that matches `filter` at `now`. Scans the table, so use it for operator
    /// commands (`show table`), not on the hot path.
    pub fn entries_matching(&self, filter: &Filter, now: u64) -> Vec<StickEntry> {
        let mut out = Vec::new();
        for m in self.core.shards.iter() {
            let shard = lock(m);
            for (_, row) in shard.iter() {
                if is_expired(row, now) && !row.pinned() {
                    continue;
                }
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

    /// Visits entries in small batches across shards, releasing each shard lock between
    /// batches. Stops immediately when `f` returns `false`, so bounded dumps do not materialize
    /// the whole table or hold a shard lock for long.
    pub fn visit_entries(&self, mut f: impl FnMut(StickEntry) -> bool) {
        const BATCH: usize = 256;
        for m in self.core.shards.iter() {
            let mut from = Some(0);
            while let Some(at) = from {
                let (rows, next) = {
                    let shard = lock(m);
                    shard.page_values(at, BATCH)
                };
                for row in rows {
                    let entry = StickEntry {
                        table: self.clone(),
                        row,
                    };
                    if !f(entry) {
                        return;
                    }
                }
                from = next;
            }
        }
    }

    /// Like [`visit_entries`](Self::visit_entries), skipping entries that have expired at `now`
    /// and are not pinned.
    pub fn visit_live_entries(&self, now: u64, mut f: impl FnMut(StickEntry) -> bool) {
        self.visit_entries(|entry| if entry.is_live(now) { f(entry) } else { true });
    }

    /// Local changes with an id greater than `after`, in id order, one per key (its latest
    /// change). Empty for a table without `peers`. Bounded by the table size. Pass `0` for
    /// all of them.
    pub fn updates_since(&self, after: u64) -> std::vec::IntoIter<UpdateRecord> {
        self.updates_upto(after, usize::MAX).into_iter()
    }

    /// At most `max` of the records of [`updates_since`](Self::updates_since), the oldest first.
    /// A caller that copies them in batches gives the thread back between batches.
    pub fn updates_upto(&self, after: u64, max: usize) -> Vec<UpdateRecord> {
        let Some(log) = &self.core.log else {
            return Vec::new();
        };
        let log = lock(log);
        log.entries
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
            .take(max)
            .collect()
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
