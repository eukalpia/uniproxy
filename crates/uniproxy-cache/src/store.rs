//! Entry storage: a slab of entries, an intrusive LRU list, and a hash index.
//!
//! Every operation is O(1) apart from the index bucket scan, which is bounded by the
//! number of entries that share one 64-bit keyed hash (in practice one). The index maps the
//! keyed hash to slot ids, and every hit compares the full primary key. A hash collision
//! therefore costs a comparison and never returns the wrong entry.

use std::collections::HashMap;
use std::rc::Rc;
use std::sync::Arc;

use crate::shown::Shown;
use crate::view::Header;

const NIL: u32 = u32::MAX;
/// Bookkeeping charged per entry: slot, index record, and the Rc header.
const ENTRY_OVERHEAD: usize = 128;
/// Bookkeeping charged per stored header field.
const HEADER_OVERHEAD: usize = 32;

/// One cached response.
#[derive(Debug)]
pub(crate) struct Entry {
    /// Keyed hash of `primary`, the index key.
    pub bucket: u64,
    pub primary: Box<[u8]>,
    /// Vary bit mask of the stored response (0 when it does not vary).
    pub vary: u8,
    /// Encoded request values for the varied headers.
    pub variant: Box<[u8]>,
    /// Its head. (Who waits on another thread may hold it as well.)
    pub shown: Arc<Shown>,
    pub body: Rc<[u8]>,
    /// When the server was asked, for `Forgotten`.
    pub asked: u64,
    /// Bytes charged against the budget.
    pub cost: usize,
}

impl Entry {
    /// Whether it is of any use for the request with this key.
    pub(crate) fn is_for(&self, primary: &[u8], vary: u8, variant: &[u8]) -> bool {
        *self.primary == *primary && self.vary == vary && *self.variant == *variant
    }
}

/// Accounted size of the head part of an entry (everything but the body).
pub(crate) fn head_cost(primary_len: usize, variant_len: usize, headers: &[Header]) -> usize {
    let fields: usize = headers
        .iter()
        .map(|h| h.name.len() + h.value.len() + HEADER_OVERHEAD)
        .sum();
    ENTRY_OVERHEAD + primary_len + variant_len + fields
}

#[derive(Debug)]
struct Slot {
    entry: Option<Entry>,
    prev: u32,
    next: u32,
    /// The number of its last use.
    used: u64,
}

#[derive(Debug)]
pub(crate) struct Store {
    slots: Vec<Slot>,
    free: Vec<u32>,
    /// Most recently used.
    head: u32,
    /// Least recently used: the eviction victim.
    tail: u32,
    index: HashMap<u64, Vec<u32>>,
    bytes: usize,
    len: usize,
    uses: u64,
}

impl Store {
    pub(crate) fn new() -> Self {
        Self {
            slots: Vec::new(),
            free: Vec::new(),
            head: NIL,
            tail: NIL,
            index: HashMap::new(),
            bytes: 0,
            len: 0,
            uses: 0,
        }
    }

    pub(crate) fn bytes(&self) -> usize {
        self.bytes
    }

    pub(crate) fn len(&self) -> usize {
        self.len
    }

    /// Ids of entries in `bucket` whose primary key is exactly `primary`.
    pub(crate) fn find(&self, bucket: u64, primary: &[u8]) -> Vec<u32> {
        let Some(ids) = self.index.get(&bucket) else {
            return Vec::new();
        };
        ids.iter()
            .copied()
            .filter(|id| self.get(*id).primary.as_ref() == primary)
            .collect()
    }

    pub(crate) fn get(&self, id: u32) -> &Entry {
        self.slots[id as usize]
            .entry
            .as_ref()
            .expect("store id refers to a live entry")
    }

    /// Gives the entry another head, with which it costs `cost`.
    pub(crate) fn renew(&mut self, id: u32, shown: Arc<Shown>, asked: u64, cost: usize) {
        let entry = self.slots[id as usize].entry.as_mut().expect("store id refers to a live entry");
        self.bytes = self.bytes - entry.cost + cost;
        (entry.shown, entry.asked, entry.cost) = (shown, asked, cost);
    }

    pub(crate) fn insert(&mut self, entry: Entry) -> u32 {
        let bucket = entry.bucket;
        self.bytes += entry.cost;
        self.len += 1;
        let id = match self.free.pop() {
            Some(id) => {
                self.slots[id as usize].entry = Some(entry);
                id
            }
            None => {
                let id = u32::try_from(self.slots.len()).expect("fewer than 2^32 entries");
                self.slots.push(Slot {
                    entry: Some(entry),
                    prev: NIL,
                    next: NIL,
                    used: 0,
                });
                id
            }
        };
        self.index.entry(bucket).or_default().push(id);
        self.push_front(id);
        id
    }

    pub(crate) fn remove(&mut self, id: u32) -> Entry {
        self.unlink(id);
        let entry = self.slots[id as usize]
            .entry
            .take()
            .expect("store id refers to a live entry");
        self.bytes -= entry.cost;
        self.len -= 1;
        if let Some(ids) = self.index.get_mut(&entry.bucket) {
            if let Some(pos) = ids.iter().position(|x| *x == id) {
                ids.swap_remove(pos);
            }
            if ids.is_empty() {
                self.index.remove(&entry.bucket);
            }
        }
        self.free.push(id);
        entry
    }

    /// Removes the entries of `bucket` that are `meant`, and says how many.
    pub(crate) fn remove_all(&mut self, bucket: u64, meant: impl Fn(&Entry) -> bool) -> usize {
        let Some(ids) = self.index.get(&bucket) else { return 0 };
        let ids: Vec<u32> = ids.iter().copied().filter(|id| meant(self.get(*id))).collect();
        ids.iter().for_each(|id| drop(self.remove(*id)));
        ids.len()
    }

    /// The entries, the most recently used first.
    pub(crate) fn recent(&self) -> impl Iterator<Item = &Entry> + '_ {
        let mut at = self.head;
        std::iter::from_fn(move || {
            (at != NIL).then(|| {
                let slot = &self.slots[at as usize];
                at = slot.next;
                slot.entry.as_ref().expect("linked slot holds an entry")
            })
        })
    }

    /// Marks `id` as most recently used.
    pub(crate) fn touch(&mut self, id: u32) {
        if self.head != id {
            self.unlink(id);
            self.push_front(id);
        }
    }

    /// Removes and returns the least recently used entry, if any.
    pub(crate) fn evict_lru(&mut self) -> Option<Entry> {
        (self.tail != NIL).then(|| self.remove(self.tail))
    }

    /// The one of `ids` that has not been used for the longest time.
    pub(crate) fn least_used(&self, ids: &[u32]) -> Option<u32> {
        ids.iter().copied().min_by_key(|id| self.slots[*id as usize].used)
    }

    fn push_front(&mut self, id: u32) {
        self.uses += 1;
        self.slots[id as usize].used = self.uses;
        self.slots[id as usize].prev = NIL;
        self.slots[id as usize].next = self.head;
        if self.head != NIL {
            self.slots[self.head as usize].prev = id;
        }
        self.head = id;
        if self.tail == NIL {
            self.tail = id;
        }
    }

    fn unlink(&mut self, id: u32) {
        let (prev, next) = {
            let slot = &self.slots[id as usize];
            (slot.prev, slot.next)
        };
        if prev != NIL {
            self.slots[prev as usize].next = next;
        } else if self.head == id {
            self.head = next;
        }
        if next != NIL {
            self.slots[next as usize].prev = prev;
        } else if self.tail == id {
            self.tail = prev;
        }
        self.slots[id as usize].prev = NIL;
        self.slots[id as usize].next = NIL;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(bucket: u64, primary: &[u8], cost: usize) -> Entry {
        Entry {
            bucket,
            primary: primary.into(),
            vary: 0,
            variant: Box::new([]),
            shown: Arc::new(Shown {
                status: 200,
                headers: Vec::new(),
                etag: None,
                last_modified: None,
                origin: Default::default(),
                life: crate::shown::Life::of(60),
                initial_age: 0,
                response_time: 0,
            }),
            body: Rc::from(&b""[..]),
            asked: 0,
            cost,
        }
    }

    #[test]
    fn two_keys_forced_into_one_bucket_never_mix() {
        // Same bucket, different primary keys: the index hands back both, and the full
        // comparison picks exactly one.
        let mut s = Store::new();
        let a = s.insert(entry(42, b"key-a", 10));
        let b = s.insert(entry(42, b"key-b", 10));
        assert_eq!(s.find(42, b"key-a"), vec![a]);
        assert_eq!(s.find(42, b"key-b"), vec![b]);
        assert!(s.find(42, b"key-c").is_empty());
        assert!(s.find(7, b"key-a").is_empty());
    }

    #[test]
    fn removing_one_colliding_entry_leaves_the_other_reachable() {
        let mut s = Store::new();
        let a = s.insert(entry(42, b"key-a", 10));
        let b = s.insert(entry(42, b"key-b", 10));
        s.remove(a);
        assert!(s.find(42, b"key-a").is_empty());
        assert_eq!(s.find(42, b"key-b"), vec![b]);
    }

    #[test]
    fn lru_evicts_in_recency_order_and_touch_moves_to_front() {
        let mut s = Store::new();
        let a = s.insert(entry(1, b"a", 10));
        let _b = s.insert(entry(2, b"b", 10));
        let _c = s.insert(entry(3, b"c", 10));
        s.touch(a);
        assert_eq!(s.evict_lru().unwrap().primary.as_ref(), b"b");
        assert_eq!(s.evict_lru().unwrap().primary.as_ref(), b"c");
        assert_eq!(s.evict_lru().unwrap().primary.as_ref(), b"a");
        assert!(s.evict_lru().is_none());
        assert_eq!((s.len(), s.bytes()), (0, 0));
    }

    #[test]
    fn byte_accounting_follows_inserts_and_removes() {
        let mut s = Store::new();
        let a = s.insert(entry(1, b"a", 100));
        s.insert(entry(2, b"b", 50));
        assert_eq!(s.bytes(), 150);
        s.remove(a);
        assert_eq!(s.bytes(), 50);
        assert_eq!(s.len(), 1);
    }

    #[test]
    fn freed_slots_are_reused() {
        let mut s = Store::new();
        let a = s.insert(entry(1, b"a", 1));
        s.remove(a);
        let again = s.insert(entry(1, b"a2", 1));
        assert_eq!(a, again);
    }
}
