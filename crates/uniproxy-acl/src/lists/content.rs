//! What is in a list: the entries, and an index for each way it is matched.

use std::sync::Arc;

use super::index::{At, Index, Parsed, Probe, Table, Way};
use super::list::Page;

/// An entry. In a list without values, `value` is empty.
#[derive(Debug, Clone)]
pub struct Entry {
    seq: u64,
    pub key: Arc<[u8]>,
    pub value: Arc<[u8]>,
}

/// A key with what each index needs of it (see `Parsed`).
pub(super) struct Ready {
    key: Arc<[u8]>,
    value: Arc<[u8]>,
    parsed: Vec<Parsed>,
}

impl Ready {
    /// Fails when `key` is no pattern in one of the ways the list is matched.
    pub(super) fn new(key: &[u8], value: &[u8], ways: &[Way]) -> Result<Ready, String> {
        let parsed = ways.iter().map(|w| w.parse(key)).collect::<Result<_, _>>()?;
        Ok(Ready { key: key.into(), value: value.into(), parsed })
    }

    pub(super) fn is_regex(&self) -> bool {
        self.parsed.iter().any(|p| matches!(p, Parsed::Regex(_)))
    }
}

#[derive(Debug, Default)]
pub(super) struct Content {
    /// By slot. A slot is used again after its entry is gone.
    entries: Vec<Option<Entry>>,
    free: Vec<u32>,
    next: u64,
    by_key: Table<Arc<[u8]>>,
    indexes: Vec<(Way, Index)>,
    /// The bytes of the keys and values of all entries.
    bytes: usize,
    /// What there was when the list was loaded.
    loaded: Size,
}

/// How much there is in a list.
#[derive(Debug, Default, Clone, Copy)]
pub(super) struct Size {
    pub entries: usize,
    /// Of keys and values.
    pub bytes: usize,
    pub regexes: usize,
}

impl Content {
    pub(super) fn new(ways: &[Way]) -> Content {
        Content { indexes: ways.iter().map(|w| (*w, w.index())).collect(), ..Content::default() }
    }

    pub(super) fn len(&self) -> usize {
        self.entries.len() - self.free.len()
    }

    fn size(&self) -> Size {
        Size { entries: self.len(), bytes: self.bytes, regexes: self.indexes.iter().map(|(_, index)| index.regexes()).sum() }
    }

    /// What has been added since it was loaded.
    pub(super) fn added(&self) -> Size {
        let now = self.size();
        Size {
            entries: now.entries.saturating_sub(self.loaded.entries),
            bytes: now.bytes.saturating_sub(self.loaded.bytes),
            regexes: now.regexes.saturating_sub(self.loaded.regexes),
        }
    }

    /// Fails when there are more entries than slots have numbers.
    pub(super) fn add(&mut self, ready: Ready) -> Result<(), String> {
        let slot = match self.free.pop() {
            Some(s) => s,
            None => {
                let slot = u32::try_from(self.entries.len()).map_err(|_| "the list is full")?;
                self.entries.push(None);
                slot
            }
        };
        let at = At { seq: self.next, slot };
        self.next += 1;
        self.by_key.add(ready.key.clone(), at);
        self.bytes += ready.key.len() + ready.value.len();
        for ((_, index), parsed) in self.indexes.iter_mut().zip(ready.parsed) {
            index.add(parsed, at);
        }
        self.entries[slot as usize] = Some(Entry { seq: at.seq, key: ready.key, value: ready.value });
        Ok(())
    }

    /// What it takes to match these entries in one more way. They have to be patterns in that way too.
    pub(super) fn index_for(&self, way: Way) -> Result<Index, String> {
        let mut index = way.index();
        let mut entries: Vec<(At, &Entry)> = self.placed().collect();
        entries.sort_by_key(|(at, _)| at.seq);
        for (at, e) in entries {
            index.add(way.parse(&e.key)?, at);
        }
        index.loaded();
        Ok(index)
    }

    /// Matches the list in one more way, with an [index](Content::index_for) of what is in it now.
    pub(super) fn add_way(&mut self, way: Way, index: Index) {
        self.indexes.push((way, index));
        self.loaded = self.size();
    }

    /// To be called after many entries have been added.
    pub(super) fn loaded(&mut self) {
        self.indexes.iter_mut().for_each(|(_, i)| i.loaded());
        self.loaded = self.size();
    }

    fn placed(&self) -> impl Iterator<Item = (At, &Entry)> {
        self.entries.iter().enumerate().filter_map(|(slot, e)| {
            let e = e.as_ref()?;
            Some((At { seq: e.seq, slot: slot as u32 }, e))
        })
    }

    fn at(&self, at: At) -> Option<&Entry> {
        self.entries.get(at.slot as usize)?.as_ref()
    }

    /// The entries with this very key, the oldest first.
    fn with_key(&self, key: &[u8]) -> Vec<At> {
        self.by_key.get(key).map(|s| s.all().to_vec()).unwrap_or_default()
    }

    pub(super) fn has_key(&self, key: &[u8]) -> bool {
        self.by_key.get(key).is_some()
    }

    /// The value of the oldest entry with this very key.
    pub(super) fn value_of(&self, key: &[u8]) -> Option<&[u8]> {
        self.at(*self.by_key.get(key)?.all().first()?).map(|e| &*e.value)
    }

    /// Returns whether there was such a key.
    pub(super) fn remove_key(&mut self, key: &[u8]) -> bool {
        let all = self.with_key(key);
        all.iter().for_each(|at| self.remove(*at));
        !all.is_empty()
    }

    /// Returns whether there was such an entry.
    pub(super) fn remove_id(&mut self, id: EntryId) -> bool {
        let at = self.by_id(id);
        at.into_iter().for_each(|at| self.remove(at));
        at.is_some()
    }

    fn remove(&mut self, at: At) {
        let Some(e) = self.entries.get_mut(at.slot as usize).and_then(Option::take) else { return };
        self.bytes = self.bytes.saturating_sub(e.key.len() + e.value.len());
        self.free.push(at.slot);
        self.by_key.remove(&*e.key, at);
        for (way, index) in &mut self.indexes {
            index.remove(*way, &e.key, at);
        }
    }

    /// The net change in stored bytes if every entry with `key` gets a value of length `new_len`.
    /// `None` when `key` is not in the list.
    pub(super) fn set_key_bytes_delta(&self, key: &[u8], new_len: usize) -> Option<isize> {
        let slots = self.by_key.get(key)?.all();
        let mut delta: isize = 0;
        for at in slots {
            if let Some(e) = self.at(*at) {
                let diff = isize::try_from(new_len).unwrap_or(isize::MAX)
                    .saturating_sub(isize::try_from(e.value.len()).unwrap_or(isize::MAX));
                delta = delta.saturating_add(diff);
            }
        }
        Some(delta)
    }

    /// Gives all entries with the key another value. Returns whether there were any.
    pub(super) fn set_key(&mut self, key: &[u8], value: &Arc<[u8]>) -> bool {
        let all = self.with_key(key);
        for at in &all {
            if let Some(e) = self.entries.get_mut(at.slot as usize).and_then(Option::as_mut) {
                self.bytes = self.bytes.saturating_sub(e.value.len()).saturating_add(value.len());
                e.value = value.clone();
            }
        }
        !all.is_empty()
    }

    pub(super) fn set_id(&mut self, id: EntryId, value: &Arc<[u8]>) -> bool {
        let at = self.by_id(id);
        if let Some(e) = at.and_then(|at| self.entries.get_mut(at.slot as usize)?.as_mut()) {
            self.bytes = self.bytes.saturating_sub(e.value.len()).saturating_add(value.len());
            e.value = value.clone();
        }
        at.is_some()
    }

    fn by_id(&self, id: EntryId) -> Option<At> {
        let slot = (id.0 >> 32) as u32;
        let e = self.entries.get(slot as usize)?.as_ref()?;
        (EntryId::new(e.seq, slot) == id).then_some(At { seq: e.seq, slot })
    }

    pub(super) fn find(&self, way: usize, probe: Probe<'_>) -> Option<&Entry> {
        self.at(self.indexes.get(way)?.1.find(probe, &self.by_key)?)
    }

    /// The entry a regex list matches `text` with, and the regex (for `map_regm`).
    pub(super) fn regex_find(&self, way: usize, text: &[u8]) -> Option<(&Entry, &regex::bytes::Regex)> {
        let (at, re) = self.indexes.get(way)?.1.regex_hit(text)?;
        Some((self.at(at)?, re))
    }

    pub(super) fn id_of(&self, way: usize, probe: Probe<'_>) -> Option<(EntryId, Entry)> {
        let at = self.indexes.get(way)?.1.find(probe, &self.by_key)?;
        Some((EntryId::new(at.seq, at.slot), self.at(at)?.clone()))
    }

    /// Up to `max` entries from slot `from` on, and where to go on.
    pub(super) fn page(&self, from: usize, max: usize) -> Page {
        let mut out = Vec::new();
        for (slot, e) in self.entries.iter().enumerate().skip(from) {
            if out.len() == max {
                return (out, Some(slot));
            }
            if let Some(e) = e {
                out.push((EntryId::new(e.seq, slot as u32), e.clone()));
            }
        }
        (out, None)
    }
}

/// Names an entry in the runtime API (`#0x…`). It stays the same as long as the entry is there,
/// and no later entry gets it until four thousand million others have come.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntryId(pub u64);

impl EntryId {
    fn new(seq: u64, slot: u32) -> EntryId {
        EntryId(u64::from(slot) << 32 | (seq & 0xffff_ffff))
    }
}
