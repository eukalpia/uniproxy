//! Whole-table operations: clearing and purging entries, scanning them by a filter, and reading the
//! update log.

use std::sync::atomic::Ordering;
use crate::error::KeyError;
use crate::filter::Filter;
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
