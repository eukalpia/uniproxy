//! In-memory stick table with HAProxy's update log.
//!
//! Each local write gets the next update id (`localupdate` in HAProxy). The log maps update
//! id to key, and a key appears once, under its latest id, as HAProxy re-keys its `eb32`
//! node. Peers push from this log. Values applied from a peer do not enter the log, so a
//! node never relays what it learned, as in HAProxy (`stktable_touch_remote`).

use std::collections::{BTreeMap, HashMap};
use std::ops::Bound;

use crate::error::Error;
use crate::table::{Scalar, TableDef};

/// Default entry bound of a store. Peers can create entries, so the bound keeps a hostile
/// peer from exhausting memory.
pub const DEFAULT_MAX_ENTRIES: usize = 1 << 18;

/// Store errors reuse the crate error type.
pub type StoreError = Error;

#[derive(Debug, Clone, PartialEq, Eq)]
struct Slot {
    values: Vec<Vec<Scalar>>,
    expire_at: u64,
    /// Update id of this key in the log, `None` for values learned from a peer.
    change: Option<u32>,
}

/// A table: its definition, entries, and the update log.
#[derive(Debug, Clone)]
pub struct TableStore {
    def: TableDef,
    slots: HashMap<Vec<u8>, Slot>,
    changes: BTreeMap<u32, Vec<u8>>,
    localupdate: u32,
    max_entries: usize,
}

impl TableStore {
    /// An empty store with the default entry bound.
    pub fn new(def: TableDef) -> Self {
        Self::with_capacity(def, DEFAULT_MAX_ENTRIES)
    }

    /// An empty store that holds at most `max_entries` keys.
    pub fn with_capacity(def: TableDef, max_entries: usize) -> Self {
        Self {
            def,
            slots: HashMap::new(),
            changes: BTreeMap::new(),
            localupdate: 0,
            max_entries,
        }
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

    /// Writes an entry locally and queues it for peers. Returns the new update id.
    ///
    /// Fails if the key or the values do not fit the definition, or if the key is new and
    /// the store is full.
    pub fn upsert(&mut self, now: u64, key: &[u8], values: Vec<Vec<Scalar>>) -> Result<u32, Error> {
        self.def.validate_key(key)?;
        self.def.validate_values(&values)?;
        if !self.slots.contains_key(key) && self.slots.len() >= self.max_entries {
            return Err(Error::Full);
        }
        self.localupdate = self.localupdate.wrapping_add(1);
        let id = self.localupdate;
        let expire_at = now.saturating_add(u64::from(self.def.expire_ms));
        if let Some(old) = self.slots.get(key).and_then(|s| s.change) {
            self.changes.remove(&old);
        }
        self.changes.insert(id, key.to_vec());
        self.slots.insert(
            key.to_vec(),
            Slot {
                values,
                expire_at,
                change: Some(id),
            },
        );
        Ok(id)
    }

    /// Stores a value learned from a peer. Does not touch the update log. `incoming` lists
    /// `(data index, values)` pairs; each replaces the leading elements of that data type.
    /// Returns `false` if the entry is new and the store is full.
    pub(crate) fn apply_remote(
        &mut self,
        now: u64,
        key: &[u8],
        incoming: &[(usize, Vec<Scalar>)],
        expire_ms: u32,
    ) -> bool {
        if !self.slots.contains_key(key) {
            if self.slots.len() >= self.max_entries {
                return false;
            }
            let zero = self.def.zero_values();
            self.slots.insert(
                key.to_vec(),
                Slot {
                    values: zero,
                    expire_at: 0,
                    change: None,
                },
            );
        }
        let Some(slot) = self.slots.get_mut(key) else {
            return false;
        };
        for (idx, vals) in incoming {
            if let Some(dst) = slot.values.get_mut(*idx) {
                for (d, s) in dst.iter_mut().zip(vals) {
                    *d = *s;
                }
            }
        }
        slot.expire_at = now.saturating_add(u64::from(expire_ms));
        true
    }

    /// Values of an entry, in definition order.
    pub fn get(&self, key: &[u8]) -> Option<&[Vec<Scalar>]> {
        self.slots.get(key).map(|s| s.values.as_slice())
    }

    /// Time (ms) at which the entry expires.
    pub fn expire_at(&self, key: &[u8]) -> Option<u64> {
        self.slots.get(key).map(|s| s.expire_at)
    }

    /// The first log record with an update id greater than `after`.
    pub fn next_change_after(&self, after: u32) -> Option<(u32, &[u8])> {
        self.changes
            .range((Bound::Excluded(after), Bound::Unbounded))
            .next()
            .map(|(id, key)| (*id, key.as_slice()))
    }

    /// Removes entries whose lifetime ended at or before `now`. Returns how many went.
    pub fn expire(&mut self, now: u64) -> usize {
        let mut removed = 0;
        let changes = &mut self.changes;
        self.slots.retain(|_, slot| {
            if slot.expire_at > now {
                return true;
            }
            if let Some(id) = slot.change {
                changes.remove(&id);
            }
            removed += 1;
            false
        });
        removed
    }

    /// Every entry, sorted by key, with its values. Comparable across stores.
    pub fn snapshot(&self) -> BTreeMap<Vec<u8>, Vec<Vec<Scalar>>> {
        self.slots
            .iter()
            .map(|(k, s)| (k.clone(), s.values.clone()))
            .collect()
    }
}
