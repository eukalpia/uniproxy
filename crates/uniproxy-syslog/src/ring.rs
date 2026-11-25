//! In-memory ring for `ring@<name>`: a bounded payload with overwrite of the oldest entries.
//!
//! Writers never wait: a contended lock counts as a drop. Readers keep a cursor and learn
//! how many entries were overwritten before they got to them (`ReadItem::Lost`).

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, TryLockError};

use crate::error::{Error, config};

/// Counters of one ring.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RingStats {
    /// Lines stored.
    pub written: u64,
    /// Stored lines removed to make room for newer ones.
    pub overwritten: u64,
    /// Lines refused: too big for the ring, or the lock was contended.
    pub dropped: u64,
}

struct Entry {
    seq: u64,
    data: Arc<[u8]>,
}

#[derive(Default)]
struct Inner {
    entries: VecDeque<Entry>,
    bytes: usize,
    next_seq: u64,
    written: u64,
    overwritten: u64,
}

/// A bounded in-memory ring of log lines.
pub struct Ring {
    name: String,
    capacity: usize,
    inner: Mutex<Inner>,
    dropped: AtomicU64,
}

/// What a reader gets back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadItem {
    /// One stored line, without the trailing LF.
    Message(Arc<[u8]>),
    /// This many lines were overwritten before the reader reached them.
    Lost(u64),
}

impl Ring {
    fn new(name: &str, capacity: usize) -> Ring {
        Ring {
            name: name.to_string(),
            capacity,
            inner: Mutex::new(Inner::default()),
            dropped: AtomicU64::new(0),
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// Maximum total payload bytes held at once.
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Stores one line. Returns false when the line was dropped instead.
    pub fn push(&self, line: &[u8]) -> bool {
        if line.len() > self.capacity {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let mut inner = match self.inner.try_lock() {
            Ok(guard) => guard,
            Err(TryLockError::Poisoned(p)) => p.into_inner(),
            Err(TryLockError::WouldBlock) => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
                return false;
            }
        };
        while inner.bytes + line.len() > self.capacity {
            let Some(old) = inner.entries.pop_front() else {
                break;
            };
            inner.bytes -= old.data.len();
            inner.overwritten += 1;
        }
        let seq = inner.next_seq;
        inner.next_seq += 1;
        inner.bytes += line.len();
        inner.written += 1;
        inner.entries.push_back(Entry {
            seq,
            data: Arc::from(line),
        });
        true
    }

    /// A reader positioned at the first line ever written. If those lines were overwritten,
    /// its first item is `ReadItem::Lost` with the number of them.
    pub fn reader(self: &Arc<Self>) -> RingReader {
        RingReader {
            ring: Arc::clone(self),
            next: 0,
        }
    }

    pub fn stats(&self) -> RingStats {
        let inner = lock(&self.inner);
        RingStats {
            written: inner.written,
            overwritten: inner.overwritten,
            dropped: self.dropped.load(Ordering::Relaxed),
        }
    }
}

/// Cursor over a ring. Holds its own position, so readers do not affect each other.
pub struct RingReader {
    ring: Arc<Ring>,
    next: u64,
}

impl RingReader {
    /// The next item, or `None` when the reader has caught up with the writers.
    pub fn next_item(&mut self) -> Option<ReadItem> {
        let inner = lock(&self.ring.inner);
        let oldest = inner.entries.front().map_or(inner.next_seq, |e| e.seq);
        if self.next < oldest {
            let lost = oldest - self.next;
            self.next = oldest;
            return Some(ReadItem::Lost(lost));
        }
        if self.next >= inner.next_seq {
            return None;
        }
        // Sequence numbers in `entries` are contiguous, so the index is the offset.
        let entry = &inner.entries[(self.next - oldest) as usize];
        self.next += 1;
        Some(ReadItem::Message(Arc::clone(&entry.data)))
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Named rings, shared by the runtime and the log targets.
#[derive(Default)]
pub struct RingSet {
    rings: Mutex<BTreeMap<String, Arc<Ring>>>,
}

impl RingSet {
    pub fn new() -> RingSet {
        RingSet::default()
    }

    /// Creates a ring with `capacity` payload bytes. The name must be unique and non-empty
    /// and must not contain whitespace.
    pub fn create(&self, name: &str, capacity: usize) -> Result<Arc<Ring>, Error> {
        if name.is_empty() || name.chars().any(char::is_whitespace) {
            return Err(config(format!("invalid ring name '{name}'")));
        }
        if capacity == 0 {
            return Err(config(format!(
                "ring '{name}' needs a size of at least 1 byte"
            )));
        }
        let mut rings = lock(&self.rings);
        if rings.contains_key(name) {
            return Err(config(format!("ring '{name}' already exists")));
        }
        let ring = Arc::new(Ring::new(name, capacity));
        rings.insert(name.to_string(), Arc::clone(&ring));
        Ok(ring)
    }

    pub fn get(&self, name: &str) -> Option<Arc<Ring>> {
        lock(&self.rings).get(name).cloned()
    }

    pub fn names(&self) -> Vec<String> {
        lock(&self.rings).keys().cloned().collect()
    }
}
