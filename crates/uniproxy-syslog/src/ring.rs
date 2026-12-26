//! In-memory ring for `ring@<name>`: bounded memory, the oldest lines go when new ones need room.
//!
//! The lock is held only to put a line in or to take references out, never while anything is
//! written or sent. Readers keep a cursor and learn how many lines went before they got to them
//! (`ReadItem::Lost`). A reader that has caught up may wait for the next line
//! (`RingReader::wait`).

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use crate::error::{Error, config};
use crate::types::Format;

/// What a line takes in memory besides its bytes, about. It counts, or a flood of empty lines
/// would grow a ring without end.
pub const LINE_COST: usize = 48;

/// Counters of one ring.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RingStats {
    /// Lines stored.
    pub written: u64,
    /// Stored lines removed to make room for newer ones.
    pub overwritten: u64,
    /// Lines refused: too big for the ring.
    pub dropped: u64,
}

/// How a ring is made: its size and the settings that a line written to it takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RingSpec {
    /// Bytes held at once, [`LINE_COST`] for each line among them.
    pub capacity: usize,
    /// Lines are cut to this many bytes. `None`: no cut.
    pub maxlen: Option<usize>,
    /// The format of the lines. `None`: the format of the `log` directive that writes them.
    pub format: Option<Format>,
}

struct Entry {
    seq: u64,
    data: Arc<[u8]>,
}

#[derive(Default)]
struct Inner {
    entries: VecDeque<Entry>,
    bytes: usize,
    /// Readers in [`RingReader::wait`]: without one there is nobody to wake.
    waiting: usize,
    next_seq: u64,
    written: u64,
    overwritten: u64,
}

/// A bounded in-memory ring of log lines.
pub struct Ring {
    name: String,
    spec: RingSpec,
    inner: Mutex<Inner>,
    arrived: Condvar,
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
    fn new(name: &str, spec: RingSpec) -> Ring {
        Ring {
            name: name.to_string(),
            spec,
            inner: Mutex::new(Inner::default()),
            arrived: Condvar::new(),
            dropped: AtomicU64::new(0),
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// Bytes held at once, [`LINE_COST`] for each line among them.
    pub fn capacity(&self) -> usize {
        self.spec.capacity
    }

    /// The format that replaces the one of the `log` directive, if the ring sets one.
    pub fn format(&self) -> Option<Format> {
        self.spec.format
    }

    /// Stores one line, cut to the ring's `maxlen`. Returns false when the line was dropped
    /// instead.
    pub fn push(&self, line: &[u8]) -> bool {
        let line = &line[..line.len().min(self.spec.maxlen.unwrap_or(usize::MAX))];
        let cost = line.len() + LINE_COST;
        if cost > self.spec.capacity {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let data = Arc::from(line);
        let mut inner = lock(&self.inner);
        while inner.bytes + cost > self.spec.capacity {
            let Some(old) = inner.entries.pop_front() else {
                break;
            };
            inner.bytes -= old.data.len() + LINE_COST;
            inner.overwritten += 1;
        }
        let seq = inner.next_seq;
        inner.next_seq += 1;
        inner.bytes += cost;
        inner.written += 1;
        inner.entries.push_back(Entry { seq, data });
        let waiting = inner.waiting > 0;
        drop(inner);
        if waiting {
            self.arrived.notify_all();
        }
        true
    }

    /// The newest lines, oldest first: at most `lines` of them, and `bytes` in all.
    pub fn newest(&self, lines: usize, bytes: usize) -> Vec<Arc<[u8]>> {
        let mut room = bytes;
        let fits = |e: &&Entry| match room.checked_sub(e.data.len()) {
            Some(left) => {
                room = left;
                true
            }
            None => false,
        };
        let mut found: Vec<_> = lock(&self.inner).entries.iter().rev().take(lines).take_while(fits).map(|e| Arc::clone(&e.data)).collect();
        found.reverse();
        found
    }

    /// A reader positioned at the first line ever written. If those lines were overwritten,
    /// its first item is `ReadItem::Lost` with the number of them.
    pub fn reader(self: &Arc<Self>) -> RingReader {
        RingReader {
            ring: Arc::clone(self),
            next: 0,
        }
    }

    /// A reader positioned after the last line written so far: it sees only newer lines.
    pub fn reader_at_end(self: &Arc<Self>) -> RingReader {
        let next = lock(&self.inner).next_seq;
        RingReader {
            ring: Arc::clone(self),
            next,
        }
    }

    /// Where a reader is that has taken everything.
    pub(crate) fn end(&self) -> u64 {
        lock(&self.inner).next_seq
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
    /// How many lines are behind it: those that it has taken, and those that were overwritten before.
    pub(crate) fn position(&self) -> u64 {
        self.next
    }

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

    /// The next lines, at least one if there is any, up to about `bytes` of them; and how many
    /// were overwritten before the reader reached them.
    pub fn next_batch(&mut self, bytes: usize) -> (Vec<Arc<[u8]>>, u64) {
        let inner = lock(&self.ring.inner);
        let oldest = inner.entries.front().map_or(inner.next_seq, |e| e.seq);
        let lost = oldest.saturating_sub(self.next);
        self.next += lost;
        let (mut taken, mut size) = (Vec::new(), 0);
        for entry in inner.entries.iter().skip((self.next - oldest) as usize) {
            if size >= bytes {
                break;
            }
            size += entry.data.len() + 1;
            taken.push(Arc::clone(&entry.data));
        }
        self.next += taken.len() as u64;
        (taken, lost)
    }

    /// Waits up to `timeout` for a line the reader has not taken yet. Returns false when the
    /// time ran out first. A true answer means `next_item` has an item (possibly `Lost`).
    pub fn wait(&mut self, timeout: Duration) -> bool {
        let mut inner = lock(&self.ring.inner);
        if self.next < inner.next_seq {
            return true;
        }
        inner.waiting += 1;
        let (mut inner, _) = self
            .ring
            .arrived
            .wait_timeout(inner, timeout)
            .unwrap_or_else(PoisonError::into_inner);
        inner.waiting -= 1;
        self.next < inner.next_seq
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

    /// Creates a ring of `capacity` bytes and no other settings. See
    /// [`RingSet::create_with`].
    pub fn create(&self, name: &str, capacity: usize) -> Result<Arc<Ring>, Error> {
        self.create_with(name, RingSpec { capacity, maxlen: None, format: None })
    }

    /// Creates a ring. The name must be unique and non-empty and must not contain whitespace.
    pub fn create_with(&self, name: &str, spec: RingSpec) -> Result<Arc<Ring>, Error> {
        if name.is_empty() || name.chars().any(char::is_whitespace) {
            return Err(config(format!("invalid ring name '{name}'")));
        }
        if spec.capacity == 0 {
            return Err(config(format!(
                "ring '{name}' needs a size of at least 1 byte"
            )));
        }
        if spec.maxlen == Some(0) {
            return Err(config(format!("ring '{name}' needs a maxlen of at least 1 byte")));
        }
        let mut rings = lock(&self.rings);
        if rings.contains_key(name) {
            return Err(config(format!("ring '{name}' already exists")));
        }
        let ring = Arc::new(Ring::new(name, spec));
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
