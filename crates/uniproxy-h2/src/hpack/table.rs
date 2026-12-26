//! Static and dynamic tables (RFC 7541 sections 2.3 and 4).

use super::{ENTRY_OVERHEAD, tables::STATIC_TABLE};
use std::collections::VecDeque;

pub(super) const STATIC_LEN: usize = STATIC_TABLE.len();

#[derive(Default)]
struct Entry {
    name: Vec<u8>,
    value: Vec<u8>,
}

impl Entry {
    fn size(&self) -> usize {
        self.name.len() + self.value.len() + ENTRY_OVERHEAD
    }
}

pub(super) struct DynamicTable {
    /// Newest first: `entries[0]` is HPACK index 62.
    entries: VecDeque<Entry>,
    size: usize,
    max_size: usize,
}

impl DynamicTable {
    pub(super) fn new(max_size: usize) -> Self {
        Self {
            entries: VecDeque::new(),
            size: 0,
            max_size,
        }
    }

    pub(super) fn max_size(&self) -> usize {
        self.max_size
    }

    pub(super) fn set_max_size(&mut self, max_size: usize) {
        self.max_size = max_size;
        self.evict_to(max_size);
    }

    /// Inserts at the front, evicting from the back. An entry larger than the whole
    /// table empties the table and is not inserted (RFC 7541 section 4.4).
    pub(super) fn insert(&mut self, name: &[u8], value: &[u8]) {
        let need = name.len() + value.len() + ENTRY_OVERHEAD;
        if need > self.max_size {
            self.entries.clear();
            self.size = 0;
            return;
        }
        // Reuse the allocation of the last evicted entry unless its capacity is much larger
        // than the new entry, so large buffers cannot stay pinned to tiny table slots.
        let recycled = self.evict_to(self.max_size - need);
        let max_cap = need.saturating_mul(2).max(256);
        let mut entry = recycled
            .filter(|e| e.name.capacity() + e.value.capacity() <= max_cap)
            .unwrap_or_default();
        entry.name.clear();
        entry.name.extend_from_slice(name);
        entry.value.clear();
        entry.value.extend_from_slice(value);
        self.size += need;
        self.entries.push_front(entry);
    }

    pub(super) fn size(&self) -> usize {
        self.size
    }

    pub(super) fn entries(&self) -> impl Iterator<Item = (&[u8], &[u8])> + '_ {
        self.entries
            .iter()
            .map(|e| (e.name.as_slice(), e.value.as_slice()))
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.entries.len()
    }

    #[cfg(test)]
    pub(super) fn allocated_bytes(&self) -> usize {
        self.entries
            .iter()
            .map(|e| e.name.capacity() + e.value.capacity())
            .sum()
    }

    /// Entry at 0-based dynamic position `pos` (0 is the newest).
    pub(super) fn get(&self, pos: usize) -> Option<(&[u8], &[u8])> {
        self.entries
            .get(pos)
            .map(|e| (e.name.as_slice(), e.value.as_slice()))
    }

    /// Evicts oldest entries until `size <= target`. Returns the last evicted entry.
    fn evict_to(&mut self, target: usize) -> Option<Entry> {
        let mut last = None;
        while self.size > target {
            let Some(e) = self.entries.pop_back() else {
                break;
            };
            self.size -= e.size();
            last = Some(e);
        }
        last
    }
}

/// Looks up any HPACK index (1-based: static table first, then the dynamic table).
pub(super) fn lookup(table: &DynamicTable, index: usize) -> Option<(&[u8], &[u8])> {
    if index == 0 {
        None
    } else if index <= STATIC_LEN {
        let (n, v) = STATIC_TABLE[index - 1];
        Some((n, v))
    } else {
        table.get(index - STATIC_LEN - 1)
    }
}
