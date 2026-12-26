//! What is in the caches, for the operator (`show cache`).

use std::cell::RefCell;
use std::sync::{Arc, Mutex, PoisonError, Weak};

use crate::cache::Tally;
use crate::{Cache, Status};

/// The unit in which space is told, bytes.
pub(crate) const BLOCK: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dump {
    pub blocks_free: usize,
    /// The most recently used first.
    pub entries: Vec<DumpEntry>,
    /// Not every entry was looked at.
    pub truncated: bool,
}

/// An entry that is fresh.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DumpEntry {
    pub hash: u32,
    /// A keyed hash of the values of the request headers that it varies on, for those may be secret (a
    /// cookie). 0: it does not vary.
    pub vary: u64,
    /// Of the body, bytes.
    pub size: usize,
    pub blocks: usize,
    /// Responses that are being sent from it.
    pub refcount: usize,
    /// Seconds.
    pub expire: u64,
}

thread_local! {
    static MINE: RefCell<Vec<(String, Cache)>> = const { RefCell::new(Vec::new()) };
}

/// What the threads count, with the name of the site.
static TALLIES: Mutex<Vec<(String, Weak<Tally>)>> = Mutex::new(Vec::new());

/// These, with their names, are the caches of this thread now.
pub fn register(caches: Vec<(String, Cache)>) {
    let tally = |(name, cache): &(String, Cache)| (name.clone(), Arc::downgrade(&cache.inner.borrow().counters.tally));
    let mut tallies = TALLIES.lock().unwrap_or_else(PoisonError::into_inner);
    tallies.retain(|(_, tally)| tally.strong_count() > 0);
    tallies.extend(caches.iter().map(tally));
    drop(tallies);
    MINE.set(caches);
}

/// How many requests of each site with a cache have ended in which way, on all threads together.
pub fn requests() -> Vec<(String, [u64; Status::ALL.len()])> {
    let mut sites: Vec<(String, [u64; Status::ALL.len()])> = Vec::new();
    let tallies = TALLIES.lock().unwrap_or_else(PoisonError::into_inner);
    for (name, tally) in tallies.iter().filter_map(|(name, tally)| Some((name, tally.upgrade()?))) {
        let here = Status::ALL.map(|status| tally.of(status));
        match sites.iter_mut().find(|(site, _)| site == name) {
            Some((_, all)) => all.iter_mut().zip(here).for_each(|(all, n)| *all += n),
            None => sites.push((name.clone(), here)),
        }
    }
    sites
}

/// Empties the caches of this thread, or the one of that name, and says how many entries they had.
/// `None`: there is none.
pub fn clear_mine(name: Option<&str>) -> Option<usize> {
    MINE.with_borrow(|mine| {
        let meant = mine.iter().filter(|(own, _)| name.is_none_or(|name| name == own));
        meant.map(|(_, cache)| cache.clear()).reduce(|a, b| a + b)
    })
}

/// The caches of this thread. At most `most` entries are looked at in all.
pub fn dump_mine(now: u64, most: usize) -> Vec<(String, Dump)> {
    let mut left = most;
    MINE.with_borrow(|mine| mine.iter().map(|(name, cache)| (name.clone(), cache.dump(now, &mut left))).collect())
}
