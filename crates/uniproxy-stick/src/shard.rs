//! One shard of a table: a hash index plus an intrusive list kept in ascending
//! [`Lru::order`]. The list is a `Vec` arena, so there is no `unsafe`.
//!
//! The head (`lru`) holds the smallest order: the least recently touched value for the
//! legacy table, and the earliest-expiring value for [`crate::StickTable`]. Both use the
//! same code. Expired values form a prefix of the list, so purge walks from the head and
//! stops at the first fresh value. Eviction takes the head.
//!
//! Every method runs under the caller's shard `Mutex`. No method blocks or allocates per
//! entry on the hot path, except the first insert into a new arena slot.

use std::collections::HashMap;
use std::hash::Hash;
use std::sync::Arc;

/// "No slot" in the arena links.
pub(crate) const NIL: usize = usize::MAX;

/// How many entries from the head an eviction may skip while looking for an unpinned one.
pub(crate) const EVICT_SCAN: usize = 32;

/// How many expired entries an insert may purge from the head before it evicts.
pub(crate) const TAIL_PURGE: usize = 4;

/// What a shard needs from a stored value.
pub(crate) trait Lru {
    /// Ascending sort key of the list.
    fn order(&self) -> u64;
    /// A pinned value is in use (a live connection). It is never evicted or purged.
    fn pinned(&self) -> bool;
}

struct Slot<K, V> {
    key: K,
    value: Arc<V>,
    /// Neighbour toward the largest order (`mru`).
    newer: usize,
    /// Neighbour toward the smallest order (`lru`).
    older: usize,
}

pub(crate) struct Shard<K, V> {
    index: HashMap<K, usize>,
    slots: Vec<Option<Slot<K, V>>>,
    free: Vec<usize>,
    /// Largest order.
    mru: usize,
    /// Smallest order.
    lru: usize,
}

impl<K: Hash + Eq + Clone, V: Lru> Shard<K, V> {
    pub(crate) fn new() -> Self {
        Self {
            index: HashMap::new(),
            slots: Vec::new(),
            free: Vec::new(),
            mru: NIL,
            lru: NIL,
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.index.len()
    }

    pub(crate) fn find_index(&self, key: &K) -> Option<usize> {
        self.index.get(key).copied()
    }

    pub(crate) fn value(&self, i: usize) -> &Arc<V> {
        &self.slot(i).value
    }

    /// Every live `(key, value)` pair, in no particular order.
    pub(crate) fn iter(&self) -> impl Iterator<Item = (&K, &Arc<V>)> {
        self.index.iter().map(|(k, &i)| (k, self.value(i)))
    }

    fn slot(&self, i: usize) -> &Slot<K, V> {
        self.slots[i].as_ref().expect("live slot index")
    }

    fn slot_mut(&mut self, i: usize) -> &mut Slot<K, V> {
        self.slots[i].as_mut().expect("live slot index")
    }

    /// Detaches linked slot `i` from the list.
    fn unlink(&mut self, i: usize) {
        let (newer, older) = {
            let s = self.slot(i);
            (s.newer, s.older)
        };
        if newer != NIL {
            self.slot_mut(newer).older = older;
        } else {
            self.mru = older;
        }
        if older != NIL {
            self.slot_mut(older).newer = newer;
        } else {
            self.lru = newer;
        }
    }

    /// Links detached slot `i` at its sorted position. Walks from the largest order down,
    /// so a value whose order is the largest is O(1).
    fn link_sorted(&mut self, i: usize) {
        let order = self.slot(i).value.order();
        let mut cur = self.mru;
        while cur != NIL && self.slot(cur).value.order() > order {
            cur = self.slot(cur).older;
        }
        if cur == NIL {
            // Smallest order: becomes the head.
            let old_lru = self.lru;
            {
                let s = self.slot_mut(i);
                s.older = NIL;
                s.newer = old_lru;
            }
            if old_lru != NIL {
                self.slot_mut(old_lru).older = i;
            } else {
                self.mru = i;
            }
            self.lru = i;
        } else {
            // Insert just after `cur` (toward the larger orders).
            let next = self.slot(cur).newer;
            {
                let s = self.slot_mut(i);
                s.older = cur;
                s.newer = next;
            }
            if next != NIL {
                self.slot_mut(next).older = i;
            } else {
                self.mru = i;
            }
            self.slot_mut(cur).newer = i;
        }
    }

    /// Moves linked slot `i` to the position its (possibly changed) order now dictates.
    pub(crate) fn reposition(&mut self, i: usize) {
        self.unlink(i);
        self.link_sorted(i);
    }

    /// Inserts a new value under `key` at its sorted position. The key must be absent.
    pub(crate) fn insert(&mut self, key: K, value: V) -> usize {
        let slot = Slot {
            key: key.clone(),
            value: Arc::new(value),
            newer: NIL,
            older: NIL,
        };
        let i = match self.free.pop() {
            Some(i) => {
                self.slots[i] = Some(slot);
                i
            }
            None => {
                self.slots.push(Some(slot));
                self.slots.len() - 1
            }
        };
        self.index.insert(key, i);
        self.link_sorted(i);
        i
    }

    /// Removes slot `i` and hands its value to `hook` before dropping the shard's reference.
    pub(crate) fn remove(&mut self, i: usize, hook: &mut dyn FnMut(&V)) {
        self.unlink(i);
        let slot = self.slots[i].take().expect("live slot index");
        self.index.remove(&slot.key);
        self.free.push(i);
        hook(&slot.value);
    }

    /// Finds `key`. An expired, unpinned value is removed (lazy expiry) and reported absent.
    pub(crate) fn find(
        &mut self,
        key: &K,
        now: u64,
        is_expired: &dyn Fn(&V, u64) -> bool,
        hook: &mut dyn FnMut(&V),
    ) -> Option<usize> {
        let i = self.find_index(key)?;
        let dead = {
            let v = self.value(i);
            is_expired(v, now) && !v.pinned()
        };
        if dead {
            self.remove(i, hook);
            return None;
        }
        Some(i)
    }

    /// Makes room for one insert. Purges up to `TAIL_PURGE` expired entries from the head,
    /// then, unless `nopurge`, evicts the head-most unpinned entry. Returns `false` when
    /// the shard is still full (nopurge, or only pinned entries).
    pub(crate) fn ensure_room(
        &mut self,
        cap: usize,
        now: u64,
        nopurge: bool,
        is_expired: &dyn Fn(&V, u64) -> bool,
        refresh: &dyn Fn(&V, u64) -> bool,
        hook: &mut dyn FnMut(&V),
    ) -> bool {
        if self.len() < cap {
            return true;
        }
        self.purge(TAIL_PURGE, now, is_expired, refresh, hook);
        if self.len() < cap {
            return true;
        }
        if nopurge {
            return false;
        }
        self.evict_one(hook)
    }

    /// Evicts the head-most unpinned entry within the first `EVICT_SCAN` positions.
    fn evict_one(&mut self, hook: &mut dyn FnMut(&V)) -> bool {
        let mut cur = self.lru;
        for _ in 0..EVICT_SCAN {
            if cur == NIL {
                break;
            }
            let (newer, pinned) = {
                let s = self.slot(cur);
                (s.newer, s.value.pinned())
            };
            if !pinned {
                self.remove(cur, hook);
                return true;
            }
            cur = newer;
        }
        false
    }

    /// Removes up to `limit` expired, unpinned entries from the head. A pinned expired entry
    /// is given a fresh order by `refresh` (which returns `true` when the order changed) and
    /// moved, as HAProxy requeues an entry that is still in use. The walk stops at the first
    /// fresh entry, because the list is sorted by order.
    pub(crate) fn purge(
        &mut self,
        limit: usize,
        now: u64,
        is_expired: &dyn Fn(&V, u64) -> bool,
        refresh: &dyn Fn(&V, u64) -> bool,
        hook: &mut dyn FnMut(&V),
    ) -> usize {
        let mut removed = 0;
        let mut cur = self.lru;
        while cur != NIL && removed < limit {
            let next = self.slot(cur).newer;
            let (expired, pinned) = {
                let v = self.value(cur);
                (is_expired(v, now), v.pinned())
            };
            if !expired {
                break;
            }
            if pinned {
                let moved = refresh(self.value(cur), now);
                if moved {
                    self.reposition(cur);
                }
            } else {
                self.remove(cur, hook);
                removed += 1;
            }
            cur = next;
        }
        removed
    }

    /// Removes every value.
    pub(crate) fn clear(&mut self, hook: &mut dyn FnMut(&V)) -> usize {
        let idxs: Vec<usize> = self.index.values().copied().collect();
        let n = idxs.len();
        for i in idxs {
            self.remove(i, hook);
        }
        n
    }
}
