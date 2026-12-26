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

/// How many entries an eviction may skip while looking for an unpinned one: it holds the lock of the
/// shard. The next one goes on where it ended.
pub(crate) const EVICT_SCAN: usize = 256;

/// How many entries a new one is compared with to find its place. A whole table from a peer would take
/// the square of its size otherwise, with the lock held.
const LINK_SCAN: usize = 64;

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
    /// Where an eviction begins to look: behind those that were pinned at the last one. `NIL`: at
    /// the smallest order. (One that is not pinned any more goes when it expires.)
    hand: usize,
}

impl<K: Hash + Eq + Clone, V: Lru> Shard<K, V> {
    pub(crate) fn new() -> Self {
        Self {
            index: HashMap::new(),
            slots: Vec::new(),
            free: Vec::new(),
            mru: NIL,
            lru: NIL,
            hand: NIL,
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

    /// Up to `max` live values starting at slot index `from`, with the next index to resume at.
    /// Callers can release the shard lock between batches and stop early without copying the shard.
    pub(crate) fn page_values(&self, from: usize, max: usize) -> (Vec<Arc<V>>, Option<usize>) {
        let mut out = Vec::with_capacity(max.min(self.slots.len().saturating_sub(from)));
        let mut i = from;
        while i < self.slots.len() && out.len() < max {
            if let Some(slot) = &self.slots[i] {
                out.push(Arc::clone(&slot.value));
            }
            i += 1;
        }
        let next = (i < self.slots.len()).then_some(i);
        (out, next)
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
        if self.hand == i {
            self.hand = newer;
        }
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
    /// so a value whose order is the largest is O(1). One that has less left than many others, as those
    /// that a peer tells of, stands a little too far from the head: it goes later than it might, and
    /// is not found once it has expired.
    fn link_sorted(&mut self, i: usize) {
        let order = self.slot(i).value.order();
        let mut cur = self.mru;
        for _ in 0..LINK_SCAN {
            if cur == NIL || self.slot(cur).value.order() <= order {
                break;
            }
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
        let _ = self.purge(TAIL_PURGE, now, is_expired, refresh, hook);
        if self.len() < cap {
            return true;
        }
        if nopurge {
            return false;
        }
        self.evict_one(hook)
    }

    /// Evicts the first unpinned entry from the hand on, if there is one among `EVICT_SCAN`.
    fn evict_one(&mut self, hook: &mut dyn FnMut(&V)) -> bool {
        for _ in 0..self.len().min(EVICT_SCAN) {
            if self.hand == NIL {
                self.hand = self.lru;
            }
            let at = self.hand;
            if !self.value(at).pinned() {
                self.remove(at, hook);
                return true;
            }
            self.hand = self.slot(at).newer;
        }
        false
    }

    /// Removes up to `limit` expired, unpinned entries from the head, inspecting at most
    /// `limit.min(self.len())` entries so budgeted purges cannot scan an unbounded run of pinned
    /// entries or loop when `now == u64::MAX`. A pinned expired entry is given a fresh order by
    /// `refresh` (which returns `true` when the order changed) and moved, as HAProxy requeues an
    /// entry that is still in use. Returns `(removed, inspected)`.
    pub(crate) fn purge(
        &mut self,
        limit: usize,
        now: u64,
        is_expired: &dyn Fn(&V, u64) -> bool,
        refresh: &dyn Fn(&V, u64) -> bool,
        hook: &mut dyn FnMut(&V),
    ) -> (usize, usize) {
        let max_steps = limit.min(self.len());
        let mut removed = 0;
        let mut inspected = 0;
        let mut cur = self.lru;
        while cur != NIL && inspected < max_steps {
            let next = self.slot(cur).newer;
            let (expired, pinned) = {
                let v = self.value(cur);
                (is_expired(v, now), v.pinned())
            };
            if !expired {
                break;
            }
            inspected += 1;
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
        (removed, inspected)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct Val {
        order: u64,
        pinned: bool,
    }

    impl Lru for Val {
        fn order(&self) -> u64 {
            self.order
        }
        fn pinned(&self) -> bool {
            self.pinned
        }
    }

    /// Live connections at the head (the oldest entries) must not make a full shard refuse a new
    /// key while an entry behind them is free to go.
    #[test]
    fn pinned_entries_at_the_head_do_not_block_eviction() {
        let mut s: Shard<u32, Val> = Shard::new();
        for k in 0..40u32 {
            s.insert(k, Val { order: u64::from(k), pinned: true });
        }
        s.insert(100, Val { order: 1000, pinned: false });
        let never = |_: &Val, _: u64| false;
        let mut hook = |_: &Val| {};
        assert!(s.ensure_room(41, 0, false, &never, &never, &mut hook));
        assert!(s.find_index(&100).is_none());
        assert_eq!(s.len(), 40);
    }

    /// Entries from a peer come with any time left.
    #[test]
    fn a_whole_table_in_any_order_is_taken_in_quickly() {
        const N: u32 = 200_000;
        let mut s: Shard<u32, Val> = Shard::new();
        let began = std::time::Instant::now();
        for k in 0..N {
            s.insert(k, Val { order: u64::from(k.wrapping_mul(0x9e37_79b9) >> 8), pinned: false });
        }
        assert!(began.elapsed().as_secs() < 5, "{:?}", began.elapsed());
        let never = |_: &Val, _: u64| false;
        for left in (0..N as usize).rev() {
            assert!(s.ensure_room(left + 1, 0, false, &never, &never, &mut |_| {}));
        }
        assert_eq!(s.len(), 0);
    }

    /// However many are in use, a place is found after some refusals, and from then on at once: the
    /// oldest that is free goes first.
    #[test]
    fn those_in_use_are_passed_once() {
        const PINNED: u32 = 10 * EVICT_SCAN as u32;
        let mut s: Shard<u32, Val> = Shard::new();
        for k in 0..PINNED + 3 {
            s.insert(k, Val { order: u64::from(k), pinned: k < PINNED });
        }
        let cap = s.len();
        let never = |_: &Val, _: u64| false;
        let room = |s: &mut Shard<u32, Val>| s.ensure_room(cap, 0, false, &never, &never, &mut |_| {});
        assert_eq!((0..11).filter(|_| !room(&mut s)).count(), 10);
        for k in PINNED..PINNED + 50 {
            assert!(s.find_index(&k).is_none() && s.find_index(&(k + 1)).is_some(), "{k}");
            s.insert(k + 3, Val { order: u64::from(k + 3), pinned: false });
            assert!(room(&mut s));
        }
    }
}
