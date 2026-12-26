//! What is in the caches, for the operator (`show cache`).

use std::cell::RefCell;

use crate::Cache;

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

/// These, with their names, are the caches of this thread now.
pub fn register(caches: Vec<(String, Cache)>) {
    MINE.set(caches);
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
