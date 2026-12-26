//! One list: looking things up, and changing it.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use uniproxy_io::ManyReaders;

use super::content::{Content, Entry, EntryId, Ready};
use super::file::{self, Columns};
use super::index::{Probe, Way};
use crate::pattern::probe;
use crate::sample::Sample;

/// How many entries the rules of a configuration may add to a list. A rule that adds what
/// clients send would otherwise fill the memory.
const MAX_BY_RULES: usize = 1_000_000;

/// The most bytes of a key, or of a value, that a rule may add.
pub(crate) const MAX_ENTRY_BYTES: usize = 16 * 1024;

/// The most bytes that the entries of the rules take in all.
pub(crate) const MAX_BYTES_BY_RULES: usize = 64 << 20;

/// How many regular expressions the rules may add. Once a list is changed at run time its
/// regular expressions are tried one after another, so their number is what a lookup costs.
pub(crate) const MAX_REGEXES_BY_RULES: usize = 1024;

/// How many entries are changed at a time: requests wait for no longer than that takes.
const BATCH: usize = 256;

/// Refuses a key or a value that is too long for a rule to add.
fn check_entry(key: &[u8], value: &[u8]) -> Result<(), String> {
    if key.len() > MAX_ENTRY_BYTES || value.len() > MAX_ENTRY_BYTES {
        return Err(format!("a key or a value of a rule may be at most {MAX_ENTRY_BYTES} bytes"));
    }
    Ok(())
}

pub struct List {
    name: String,
    columns: Columns,
    content: ManyReaders<Content>,
    /// Changes are made one after another.
    changes: Mutex<Changes>,
}

/// Some entries with their names, and where the ones after them start.
pub type Page = (Vec<(EntryId, Entry)>, Option<usize>);

/// What only those who change the list need.
#[derive(Default)]
struct Changes {
    ways: Vec<Way>,
    /// The version in use.
    version: u32,
    /// Versions that are being prepared, to replace the one in use at one stroke.
    prepared: Vec<(u32, Content)>,
    last: u32,
}

/// A change by the key of an entry or by its number.
#[derive(Debug, Clone, Copy)]
pub enum Change<'a> {
    Key(&'a [u8]),
    Id(EntryId),
}

impl std::fmt::Debug for List {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "List({:?}, {} entries)", self.name, self.len())
    }
}

impl List {
    pub(super) fn load(name: &str, columns: Columns, text: &[u8]) -> Result<List, String> {
        let mut content = Content::new(&[]);
        for (line, key, value) in file::entries(text, columns) {
            let ready = Ready::new(key, value, &[]);
            ready.and_then(|r| content.add(r)).map_err(|e| format!("line {line}: {e}"))?;
        }
        content.loaded();
        Ok(List { name: name.to_owned(), columns, content: ManyReaders::new(content), changes: Mutex::default() })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn columns(&self) -> Columns {
        self.columns
    }

    pub fn len(&self) -> usize {
        self.content.read(Content::len)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn changes(&self) -> MutexGuard<'_, Changes> {
        self.changes.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Prepares the list for being matched in this way, and returns the number to do so with.
    /// Fails when an entry is no pattern for it.
    pub(crate) fn way(&self, way: Way) -> Result<usize, String> {
        let mut changes = self.changes();
        if let Some(i) = changes.ways.iter().position(|w| *w == way) {
            return Ok(i);
        }
        // A version that is being prepared may come into force, so it is matched in every way as well.
        let failed = |e| format!("'{}': {e}", self.name);
        let index = self.content.read(|c| c.index_for(way)).map_err(failed)?;
        let prepared: Vec<_> = changes.prepared.iter().map(|(_, c)| c.index_for(way)).collect::<Result<_, _>>().map_err(failed)?;
        self.content.write(|c| c.add_way(way, index));
        for ((_, content), index) in changes.prepared.iter_mut().zip(prepared) {
            content.add_way(way, index);
        }
        changes.ways.push(way);
        Ok(changes.ways.len() - 1)
    }

    /// Whether an entry matches.
    pub(crate) fn contains(&self, way: usize, probe: Probe<'_>) -> bool {
        self.content.read(|c| c.find(way, probe).is_some())
    }

    /// The entry that matches. `f` must not use the list.
    pub(crate) fn find<R>(&self, way: usize, probe: Probe<'_>, f: impl FnOnce(&Entry) -> R) -> Option<R> {
        self.content.read(|c| c.find(way, probe).map(f))
    }

    /// Like [`List::find`] for a regex way, with the regex that matched (its groups are used).
    pub(crate) fn find_regex<R>(&self, way: usize, text: &[u8], f: impl FnOnce(&Entry, &regex::bytes::Regex) -> R) -> Option<R> {
        self.content.read(|c| c.regex_find(way, text).map(|(e, re)| f(e, re)))
    }

    /// The entry with this very key, whatever the list is matched with.
    pub fn has_key(&self, key: &[u8]) -> bool {
        self.content.read(|c| c.has_key(key))
    }

    /// What `value` matches in each way the list is matched.
    pub fn lookup(&self, value: &str) -> Vec<(Way, Option<(EntryId, Entry)>)> {
        let ways = self.changes().ways.clone();
        let find = |(i, way): (usize, Way)| {
            let sample = Sample::Str(value.as_bytes().into());
            (way, probe(way.method, sample, |p| self.content.read(|c| c.id_of(i, p))).flatten())
        };
        ways.into_iter().enumerate().map(find).collect()
    }

    /// Up to `max` entries, and where to go on: the first call is with 0. Of `version`, or of
    /// the one in use. `None`: there is no such version.
    pub fn page(&self, version: Option<u32>, from: usize, max: usize) -> Option<Page> {
        let changes = self.changes();
        match version {
            Some(v) if v != changes.version => {
                changes.prepared.iter().find(|(n, _)| *n == v).map(|(_, c)| c.page(from, max))
            }
            _ => Some(self.content.read(|c| c.page(from, max))),
        }
    }

    /// Runs `change` on a version, or on the one in use. It hears in which ways the list is matched, which stays so
    /// until it is done.
    fn change<R>(&self, version: Option<u32>, change: impl FnOnce(&mut Content, &[Way]) -> R) -> Result<R, String> {
        let mut changes = self.changes();
        let Changes { ways, version: in_use, prepared, .. } = &mut *changes;
        match version {
            Some(v) if v != *in_use => match prepared.iter_mut().find(|(n, _)| *n == v) {
                Some((_, c)) => Ok(change(c, ways)),
                None => Err(no_version(v)),
            },
            _ => Ok(self.content.write(|c| change(c, ways))),
        }
    }

    /// Adds entries. The ones before the first that is no pattern stay added.
    pub fn add<'a>(&self, version: Option<u32>, entries: impl IntoIterator<Item = (&'a [u8], &'a [u8])>) -> Result<(), String> {
        let mut ways = self.changes().ways.clone();
        let mut entries = entries.into_iter();
        loop {
            let next: Vec<_> = entries.by_ref().take(BATCH).collect();
            let wrong = loop {
                let mut wrong = None;
                let mut batch = Vec::new();
                for (key, value) in &next {
                    match Ready::new(key, value, &ways) {
                        Ok(r) => batch.push(r),
                        Err(e) => {
                            wrong = Some(e);
                            break;
                        }
                    }
                }
                if batch.is_empty() {
                    return wrong.map_or(Ok(()), Err);
                }
                // They are made ready before the others have to wait. If the list is matched in another way meanwhile,
                // they are not ready for that one.
                let more = self.change(version, |c, now| {
                    if *now != *ways {
                        return Ok(Some(now.to_vec()));
                    }
                    batch.into_iter().try_for_each(|r| c.add(r)).map(|()| None)
                })??;
                match more {
                    Some(now) => ways = now,
                    None => break wrong,
                }
            };
            if let Some(e) = wrong {
                return Err(e);
            }
        }
    }

    /// Adds an entry for a rule, unless the key is there already.
    pub fn add_by_rule(&self, key: &[u8]) -> Result<(), String> {
        if self.has_key(key) {
            return Ok(());
        }
        self.insert_by_rule(key, b"")
    }

    /// Sets the value of a key for a rule, or adds it.
    pub fn set_by_rule(&self, key: &[u8], value: &[u8]) -> Result<(), String> {
        check_entry(key, value)?;
        // Mostly nothing changes, and that can be found out without stopping the readers.
        let same = self.content.read(|c| c.value_of(key).is_some_and(|v| v == value));
        if same {
            return Ok(());
        }
        self.insert_by_rule(key, value)
    }

    fn insert_by_rule(&self, key: &[u8], value: &[u8]) -> Result<(), String> {
        check_entry(key, value)?;
        let mut prepared: Option<(Vec<Way>, Ready)> = None;
        loop {
            // Prepare regex/pattern entries outside the `changes` mutex so compilation never blocks
            // other writers or readers.
            if prepared.is_none() && !self.has_key(key) {
                let ways = self.changes().ways.clone();
                let ready = Ready::new(key, value, &ways)?;
                prepared = Some((ways, ready));
            }
            let changes = self.changes();
            let (added, delta) = self
                .content
                .read(|c| (c.added(), c.set_key_bytes_delta(key, value.len())));
            if let Some(delta) = delta {
                if delta > 0 && added.bytes.saturating_add(delta as usize) > MAX_BYTES_BY_RULES {
                    return Err(format!("rules may add no more than {MAX_BYTES_BY_RULES} bytes"));
                }
                self.content.write(|c| c.set_key(key, &value.into()));
                return Ok(());
            }
            if added.bytes.saturating_add(key.len()).saturating_add(value.len()) > MAX_BYTES_BY_RULES {
                return Err(format!("rules may add no more than {MAX_BYTES_BY_RULES} bytes"));
            }
            if added.entries >= MAX_BY_RULES {
                return Err(format!("rules may add no more than {MAX_BY_RULES} entries"));
            }
            let ready = match prepared.take() {
                Some((ways, ready)) if ways == changes.ways => ready,
                _ => {
                    let ways = changes.ways.clone();
                    drop(changes);
                    let ready = Ready::new(key, value, &ways)?;
                    prepared = Some((ways, ready));
                    continue;
                }
            };
            if ready.is_regex() && added.regexes >= MAX_REGEXES_BY_RULES {
                return Err(format!("rules may add no more than {MAX_REGEXES_BY_RULES} regular expressions"));
            }
            return self.content.write(|c| c.add(ready));
        }
    }

    /// Removes entries. Returns whether there were any.
    pub fn remove(&self, what: Change<'_>) -> bool {
        if matches!(what, Change::Key(k) if !self.has_key(k)) {
            return false;
        }
        let _changes = self.changes();
        self.content.write(|c| match what {
            Change::Key(key) => c.remove_key(key),
            Change::Id(id) => c.remove_id(id),
        })
    }

    /// Gives entries another value. Returns whether there were any.
    pub fn set(&self, what: Change<'_>, value: &[u8]) -> bool {
        let value: Arc<[u8]> = value.into();
        let _changes = self.changes();
        self.content.write(|c| match what {
            Change::Key(key) => c.set_key(key, &value),
            Change::Id(id) => c.set_id(id, &value),
        })
    }

    /// Removes all entries of a version, or of the one in use.
    pub fn clear(&self, version: Option<u32>) -> Result<(), String> {
        // The old entries are freed after the lock is given back.
        self.change(version, |c, ways| std::mem::replace(c, Content::new(ways))).map(drop)
    }

    /// The version in use, and the last one that was begun.
    pub fn versions(&self) -> (u32, u32) {
        let changes = self.changes();
        (changes.version, changes.last)
    }

    /// Begins a new version, which is empty, and returns its number.
    pub fn prepare(&self) -> Result<u32, String> {
        let mut changes = self.changes();
        if changes.prepared.len() >= 8 {
            return Err("there are 8 prepared versions already: commit one".into());
        }
        changes.last = changes.last.wrapping_add(1);
        let (version, content) = (changes.last, Content::new(&changes.ways));
        changes.prepared.push((version, content));
        Ok(version)
    }

    /// Puts a prepared version in the place of the one in use. Older ones are given up.
    pub fn commit(&self, version: u32) -> Result<(), String> {
        let mut changes = self.changes();
        let i = changes.prepared.iter().position(|(v, _)| *v == version).ok_or_else(|| no_version(version))?;
        let mut old: Vec<_> = changes.prepared.drain(..=i).collect();
        let Some((_, mut new)) = old.pop() else { return Ok(()) };
        new.loaded();
        changes.version = version;
        let before = self.content.write(|c| std::mem::replace(c, new));
        drop(changes);
        drop((before, old));
        Ok(())
    }
}

fn no_version(v: u32) -> String {
    format!("there is no version {v}")
}
