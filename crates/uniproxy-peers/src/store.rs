//! In-memory stick table with HAProxy's update log.
//!
//! Each local write gets the next update id (`localupdate` in HAProxy). The log maps update
//! id to key, and a key appears once, under its latest id, as HAProxy re-keys its `eb32`
//! node. Peers push from this log. Values applied from a peer do not enter the log, so a
//! node never relays what it learned, as in HAProxy (`stktable_touch_remote`). An own write that they replace leaves it.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;

use crate::error::Error;
use crate::table::{KeyType, Scalar, TableDef, string_key};

/// Default entry bound of a store. Peers can create entries, so the bound keeps a hostile
/// peer from exhausting memory.
pub const DEFAULT_MAX_ENTRIES: usize = 1 << 18;

/// Store errors reuse the crate error type.
pub type StoreError = Error;

/// One entry. Its values are one flat slice: the elements of each data type in definition order.
/// A table of many entries pays for one allocation per entry, not one per data type.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Slot {
    values: Box<[Scalar]>,
    expire_at: u64,
    /// Update id of this key in the log, `None` for values learned from a peer.
    change: Option<u32>,
    /// The session that the values were learned in, 0 for a local write.
    told_by: u64,
}

/// A table: its definition, entries, and the update log.
#[derive(Debug, Clone)]
pub struct TableStore {
    def: TableDef,
    /// Where each data type starts in the flat values: `starts[i]..starts[i + 1]`.
    starts: Vec<usize>,
    /// Ordered by key, so that a full resync can walk every entry with a cursor.
    slots: BTreeMap<Vec<u8>, Slot>,
    /// Entries ordered by `(expire_at, key)` so expiry and eviction take the earliest entry in
    /// O(log n) instead of scanning the whole table.
    by_expire: BTreeSet<(u64, Vec<u8>)>,
    changes: BTreeMap<u32, Vec<u8>>,
    localupdate: u32,
    max_entries: usize,
    /// Shards of the section (0: none), see [`crate::shard`]. Nothing is hashed without them.
    shards: u32,
    /// The seed of the hash of the keys: the hash of the table name, as HAProxy keeps it.
    seed: u64,
}

impl TableStore {
    /// An empty store with the default entry bound.
    pub fn new(def: TableDef) -> Self {
        Self::with_capacity(def, DEFAULT_MAX_ENTRIES)
    }

    /// An empty store that holds at most `max_entries` keys.
    pub fn with_capacity(def: TableDef, max_entries: usize) -> Self {
        let ends = def.data.iter().scan(0, |at, spec| {
            *at += spec.nbelem as usize;
            Some(*at)
        });
        let starts = std::iter::once(0).chain(ends).collect();
        Self {
            def,
            starts,
            slots: BTreeMap::new(),
            by_expire: BTreeSet::new(),
            changes: BTreeMap::new(),
            localupdate: 0,
            max_entries,
            shards: 0,
            seed: 0,
        }
    }

    /// Makes the table sharded: `shards` shards of the section (0 for none). Set before the first
    /// entry, so every entry has its shard.
    pub fn set_shards(&mut self, shards: u32) {
        self.shards = shards;
        self.seed = crate::shard::table_seed(&self.def.name);
    }

    /// The shard of `key` in this table (0 without shards). The key is hashed as HAProxy hashes
    /// it: an integer as it lies in the memory of the host, a string up to its first NUL.
    pub fn shard_of(&self, key: &[u8]) -> u32 {
        if self.shards == 0 {
            return 0;
        }
        let hashed = match self.def.key_type {
            KeyType::Sint => match <[u8; 4]>::try_from(key) {
                Ok(be) => i32::from_be_bytes(be).to_ne_bytes().to_vec(),
                Err(_) => key.to_vec(),
            },
            KeyType::Str => string_key(key, self.def.key_len).to_vec(),
            KeyType::Ipv4 | KeyType::Ipv6 | KeyType::Bin => key.to_vec(),
        };
        crate::shard::shard_with_seed(&hashed, self.seed, self.shards)
    }

    /// The table definition.
    pub fn def(&self) -> &TableDef {
        &self.def
    }

    /// Number of entries.
    pub fn len(&self) -> usize {
        self.slots.len()
    }

    /// Whether the table has no entries.
    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    /// Id of the last local update (0 before any).
    pub fn localupdate(&self) -> u32 {
        self.localupdate
    }

    /// Evicts the entry with the earliest expiry time. Returns `false` if the store is empty.
    fn evict_oldest(&mut self) -> bool {
        let Some((_, key)) = self.by_expire.pop_first() else {
            return false;
        };
        if let Some(slot) = self.slots.remove(&key)
            && let Some(id) = slot.change
        {
            self.changes.remove(&id);
        }
        true
    }

    /// Writes an entry locally and queues it for peers. Returns the new update id.
    ///
    /// When the store is at capacity, a new key evicts the earliest-expiring entry so peer
    /// replication keeps pace with the stick table's own eviction. Fails if the key or values do
    /// not fit the definition, or if `max_entries` is zero.
    pub fn upsert(&mut self, now: u64, key: &[u8], values: Vec<Vec<Scalar>>) -> Result<u32, Error> {
        self.def.validate_key(key)?;
        self.def.validate_values(&values)?;
        let key = if self.def.key_type == KeyType::Str { string_key(key, self.def.key_len) } else { key };
        if self.max_entries == 0 {
            return Err(Error::Full);
        }
        let existing = self.slots.get(key).map(|s| (s.expire_at, s.change));
        if existing.is_none() {
            while self.slots.len() >= self.max_entries {
                if !self.evict_oldest() {
                    return Err(Error::Full);
                }
            }
        }
        self.localupdate = self.localupdate.wrapping_add(1);
        let id = self.localupdate;
        let expire_at = now.saturating_add(u64::from(self.def.expire_ms));
        let owned = key.to_vec();
        if let Some((old_expire, old_change)) = existing {
            if old_expire != expire_at {
                self.by_expire.remove(&(old_expire, owned.clone()));
                self.by_expire.insert((expire_at, owned.clone()));
            }
            if let Some(old_id) = old_change {
                self.changes.remove(&old_id);
            }
        } else {
            self.by_expire.insert((expire_at, owned.clone()));
        }
        self.changes.insert(id, owned.clone());
        let flat: Box<[Scalar]> = values.into_iter().flatten().collect();
        self.slots.insert(
            owned,
            Slot {
                values: flat,
                expire_at,
                change: Some(id),
                told_by: 0,
            },
        );
        Ok(id)
    }

    /// Stores a value learned from a peer. `incoming` lists `(data index, values)` pairs; each replaces the
    /// leading elements of that data type. Evicts the earliest-expiring entry when full.
    /// `session`: the number of the session with the peer. Returns `false` if nothing was stored: `max_entries` is 0, or
    /// the peer has said nothing that this table keeps.
    ///
    /// An own write that no peer has got yet is over when all of it is replaced: under its record they would get what the
    /// peer has said, and that one may have counted on since.
    pub(crate) fn apply_remote(
        &mut self,
        session: u64,
        now: u64,
        key: &[u8],
        incoming: &[(usize, Vec<Scalar>)],
        expire_ms: u32,
    ) -> bool {
        let mut shared = self.def.data.iter().enumerate().filter(|(_, spec)| !spec.ty.is_local()).peekable();
        // (A table may have no data: then the key is what it is about.)
        if self.max_entries == 0 || incoming.is_empty() && shared.peek().is_some() {
            return false;
        }
        let is_all = shared.all(|(at, spec)| incoming.iter().any(|(i, vals)| *i == at && vals.len() >= spec.nbelem as usize));
        let expire_at = now.saturating_add(u64::from(expire_ms));
        let old_expire = self.slots.get(key).map(|s| s.expire_at);
        if old_expire.is_none() {
            while self.slots.len() >= self.max_entries {
                if !self.evict_oldest() {
                    return false;
                }
            }
            let owned = key.to_vec();
            let zero = self.def.zero_values().into_iter().flatten().collect();
            self.by_expire.insert((expire_at, owned.clone()));
            self.slots.insert(owned, Slot { values: zero, expire_at, change: None, told_by: session });
        } else if let Some(prev) = old_expire
            && prev != expire_at
        {
            let owned = key.to_vec();
            self.by_expire.remove(&(prev, owned.clone()));
            self.by_expire.insert((expire_at, owned));
        }
        let Some(slot) = self.slots.get_mut(key) else {
            return false;
        };
        for (idx, vals) in incoming {
            if let (Some(&start), Some(&end)) = (self.starts.get(*idx), self.starts.get(*idx + 1)) {
                for (d, s) in slot.values[start..end].iter_mut().zip(vals) {
                    *d = *s;
                }
            }
        }
        (slot.expire_at, slot.told_by) = (expire_at, session);
        if is_all && let Some(id) = slot.change.take() {
            self.changes.remove(&id);
        }
        true
    }

    /// Whether the values of `key` are those that the peer of this session has told in it.
    pub(crate) fn is_told_by(&self, session: u64, key: &[u8]) -> bool {
        self.slots.get(key).is_some_and(|s| s.told_by == session)
    }

    /// Values of an entry, in definition order: one list per data type.
    pub fn get(&self, key: &[u8]) -> Option<Vec<Vec<Scalar>>> {
        self.slots.get(key).map(|s| self.nested(&s.values))
    }

    /// The flat values of an entry split per data type.
    fn nested(&self, flat: &[Scalar]) -> Vec<Vec<Scalar>> {
        self.starts.windows(2).map(|w| flat[w[0]..w[1]].to_vec()).collect()
    }

    /// Time (ms) at which the entry expires.
    pub fn expire_at(&self, key: &[u8]) -> Option<u64> {
        self.slots.get(key).map(|s| s.expire_at)
    }

    /// The first log record after `after`, in update order. Ids are compared modulo 2^32, as
    /// HAProxy does: the records from `after` up to the last local update are pending. Records
    /// older than that (left from before the counter wrapped) are not.
    pub fn next_change_after(&self, after: u32) -> Option<(u32, &[u8])> {
        let span = u64::from(self.localupdate.wrapping_sub(after));
        if span == 0 {
            return None;
        }
        let end = u64::from(after) + span;
        let found = if end <= u64::from(u32::MAX) {
            self.changes
                .range((Bound::Excluded(after), Bound::Included(end as u32)))
                .next()
        } else {
            // The update counter wrapped: the ids above `after` come first, then the small ones.
            self.changes
                .range((Bound::Excluded(after), Bound::Unbounded))
                .next()
                .or_else(|| {
                    let wrapped = (end - (u64::from(u32::MAX) + 1)) as u32;
                    self.changes.range(..=wrapped).next()
                })
        };
        found.map(|(id, key)| (*id, key.as_slice()))
    }

    /// Removes entries whose lifetime ended at or before `now`. Returns how many went.
    pub fn expire(&mut self, now: u64) -> usize {
        self.expire_some(now, usize::MAX)
    }

    /// Removes at most `budget` entries whose lifetime ended at or before `now`, earliest first,
    /// so each tick does bounded O(budget * log n) work even on a wave of simultaneous expiries.
    pub fn expire_some(&mut self, now: u64, budget: usize) -> usize {
        let mut removed = 0;
        while removed < budget {
            let Some((exp, _)) = self.by_expire.first() else {
                break;
            };
            if *exp > now {
                break;
            }
            let Some((_, key)) = self.by_expire.pop_first() else {
                break;
            };
            if let Some(slot) = self.slots.remove(&key)
                && let Some(id) = slot.change
            {
                self.changes.remove(&id);
            }
            removed += 1;
        }
        removed
    }

    /// The first entry after `after` in key order (the first one for `None`), with its update id
    /// in the log: `None` for an entry that was learned from a peer. A full resync walks the table
    /// this way, so entries learned from one peer reach the others too.
    pub fn scan_after(&self, after: Option<&[u8]>) -> Option<(&[u8], Option<u32>)> {
        let lower = after.map_or(Bound::Unbounded, Bound::Excluded);
        self.slots.range::<[u8], _>((lower, Bound::Unbounded)).next().map(|(k, s)| (k.as_slice(), s.change))
    }

    /// Every entry, sorted by key, with its values. Comparable across stores.
    pub fn snapshot(&self) -> BTreeMap<Vec<u8>, Vec<Vec<Scalar>>> {
        self.slots
            .iter()
            .map(|(k, s)| (k.clone(), self.nested(&s.values)))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::table::{DataSpec, DataType};

    fn store() -> TableStore {
        let def = TableDef::new("t", KeyType::Str, 4, 10_000, vec![DataSpec::new(DataType::Gpc0)]).unwrap();
        TableStore::new(def)
    }

    #[test]
    fn an_own_write_is_over_when_a_peer_has_replaced_all_of_it() {
        let data = vec![DataSpec::new(DataType::Gpc0), DataSpec::new(DataType::ConnCur), DataSpec::new(DataType::HttpReqCnt)];
        let def = TableDef::new("t", KeyType::Str, 4, 10_000, data).unwrap();
        let at = |ty| def.data_index(ty).unwrap();
        let (gpc, req) = (at(DataType::Gpc0), at(DataType::HttpReqCnt));
        let one = |n| vec![Scalar::Uint(n)];
        let mut s = TableStore::new(def);
        s.upsert(0, b"a", vec![one(1), one(1), one(1)]).unwrap();
        // It has said a part of what there is: the rest is still ours to tell, to the others.
        assert!(s.apply_remote(7, 0, b"a", &[(gpc, one(5))], 10_000));
        assert_eq!(s.next_change_after(0), Some((1, &b"a"[..])));
        assert!(s.is_told_by(7, b"a") && !s.is_told_by(8, b"a"));
        assert!(s.apply_remote(7, 0, b"a", &[(gpc, one(5)), (req, one(6))], 10_000));
        assert_eq!((s.next_change_after(0), s.len()), (None, 1));
        // The next write is told again.
        s.upsert(0, b"a", vec![one(6), one(1), one(6)]).unwrap();
        assert_eq!(s.next_change_after(0), Some((2, &b"a"[..])));
        assert!(!s.is_told_by(7, b"a"));
        // Who says nothing that is kept here changes nothing.
        assert!(!s.apply_remote(7, 0, b"a", &[], 10_000) && !s.apply_remote(7, 0, b"b", &[], 10_000));
        assert_eq!((s.next_change_after(0), s.len(), s.is_told_by(7, b"a")), (Some((2, &b"a"[..])), 1, false));
    }

    #[test]
    fn a_table_without_data_learns_the_keys() {
        for data in [vec![], vec![DataSpec::new(DataType::ConnCur)]] {
            let mut s = TableStore::new(TableDef::new("t", KeyType::Str, 4, 10_000, data).unwrap());
            assert!(s.apply_remote(1, 0, b"a", &[], 10_000));
            assert_eq!(s.len(), 1);
        }
    }

    fn put(s: &mut TableStore, key: &[u8]) -> u32 {
        s.upsert(0, key, vec![vec![Scalar::Uint(1)]]).unwrap()
    }

    #[test]
    fn updates_after_the_counter_wraps_are_pending() {
        let mut s = store();
        s.localupdate = u32::MAX - 1;
        let before = put(&mut s, b"a"); // u32::MAX
        let after = put(&mut s, b"b"); // 0: the counter wrapped
        assert_eq!((before, after), (u32::MAX, 0));
        assert_eq!(s.next_change_after(u32::MAX - 2), Some((u32::MAX, &b"a"[..])));
        assert_eq!(s.next_change_after(u32::MAX), Some((0, &b"b"[..])));
        assert_eq!(s.next_change_after(0), None);
    }

    #[test]
    fn records_from_before_the_wrap_are_not_pending_once_passed() {
        let mut s = store();
        s.localupdate = u32::MAX - 1;
        put(&mut s, b"old"); // u32::MAX - 0
        put(&mut s, b"x"); // 0 (wrapped)
        put(&mut s, b"y"); // 1
        // Pushed up to 0: the next pending record is 1, not the old u32::MAX - 0 record.
        assert_eq!(s.next_change_after(0), Some((1, &b"y"[..])));
        assert_eq!(s.next_change_after(1), None);
    }

    #[test]
    fn an_entry_learned_from_a_peer_expires_when_it_is_due() {
        let def = TableDef::new("t", KeyType::Str, 4, 10_000, vec![DataSpec::new(DataType::Gpc0)]).unwrap();
        let mut s = TableStore::new(def);
        assert!(s.apply_remote(1, 0, b"a", &[(0, vec![Scalar::Uint(1)])], 10_000));
        assert_eq!(s.expire(9_999), 0);
        assert_eq!(s.expire(10_000), 1);
    }

    #[test]
    fn expiry_removes_each_entry_when_it_is_due() {
        let def = TableDef::new("t", KeyType::Str, 4, 10_000, vec![DataSpec::new(DataType::Gpc0)]).unwrap();
        let mut s = TableStore::new(def);
        s.upsert(0, b"a", vec![vec![Scalar::Uint(1)]]).unwrap();
        s.upsert(5_000, b"b", vec![vec![Scalar::Uint(1)]]).unwrap();
        assert_eq!(s.expire(9_999), 0);
        assert_eq!(s.expire(10_000), 1, "a is due at 10 s");
        assert_eq!(s.expire(14_999), 0);
        assert_eq!(s.expire(15_000), 1, "b is due at 15 s");
        assert!(s.is_empty());
    }
}
