//! Single-producer, single-consumer byte ring, one per event-loop thread.
//!
//! The producer is the [`LogHandle`] owned by one thread. The consumer is the
//! writer thread. The ring is made of `AtomicU8` cells, so the crate needs no
//! `unsafe`: each byte is an atomic cell written with `Relaxed` stores, and
//! the line boundary is published with a single `Release` store of `head`
//! that pairs with the consumer's `Acquire` load. Lines are published whole
//! or not at all.
//!
//! The producer never takes a lock, never allocates, and never waits. When
//! there is no room for a line, the line is dropped and counted.

use std::cell::Cell;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicU8;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering::{Acquire, Relaxed, Release};
use std::thread::Thread;

use uniproxy_syslog::Level;

use crate::line::{LineBuf, Target};

/// Pads a value to its own cache line so that producer and consumer indices
/// do not share a line.
#[repr(align(128))]
pub(crate) struct Padded<T>(pub(crate) T);

/// Shared state of one ring. `head` is written only by the producer, `tail`
/// only by the consumer.
pub(crate) struct Ring {
    buf: Box<[AtomicU8]>,
    mask: u64,
    cap: u64,
    /// Absolute byte count published by the producer.
    pub(crate) head: Padded<AtomicU64>,
    /// Absolute byte count consumed by the writer.
    pub(crate) tail: Padded<AtomicU64>,
    /// Lines dropped because the ring was full (or closed).
    pub(crate) dropped: AtomicU64,
    /// Set by the writer when it has exited. Later lines are counted as dropped.
    pub(crate) closed: AtomicBool,
}

impl Ring {
    /// Creates a ring of `cap` bytes. `cap` must be a power of two.
    pub(crate) fn new(cap: usize) -> Ring {
        debug_assert!(cap.is_power_of_two());
        Ring {
            buf: (0..cap).map(|_| AtomicU8::new(0)).collect(),
            mask: cap as u64 - 1,
            cap: cap as u64,
            head: Padded(AtomicU64::new(0)),
            tail: Padded(AtomicU64::new(0)),
            dropped: AtomicU64::new(0),
            closed: AtomicBool::new(false),
        }
    }

    /// Consumer side: copies every published byte out through `emit`, in at
    /// most `scratch.len()`-sized pieces, and releases the space as soon as
    /// each piece is copied (before `emit` runs). Returns the bytes moved.
    /// Must only be called from the writer thread.
    pub(crate) fn drain(&self, scratch: &mut [u8], emit: &mut dyn FnMut(&[u8])) -> usize {
        let head = self.head.0.load(Acquire);
        // Only the writer stores `tail`, so reading our own value is fine.
        let mut tail = self.tail.0.load(Relaxed);
        let start = tail;
        while tail < head {
            let n = (head - tail).min(scratch.len() as u64) as usize;
            for (i, slot) in scratch[..n].iter_mut().enumerate() {
                *slot = self.buf[((tail + i as u64) & self.mask) as usize].load(Relaxed);
            }
            tail += n as u64;
            self.tail.0.store(tail, Release);
            emit(&scratch[..n]);
        }
        (tail - start) as usize
    }
}

/// Producer-side view of a ring while one line is being written.
pub(crate) struct RingCursor<'a> {
    ring: &'a Ring,
    /// Absolute position of the next byte to write.
    pub(crate) pos: u64,
    /// Last observed consumer position (may be stale, never ahead).
    pub(crate) tail: u64,
    /// Set when the line did not fit. Nothing of the line is published.
    pub(crate) overflow: bool,
}

impl<'a> RingCursor<'a> {
    pub(crate) fn new(ring: &'a Ring, head: u64, tail: u64) -> Self {
        RingCursor {
            ring,
            pos: head,
            tail,
            overflow: false,
        }
    }

    pub(crate) fn put(&mut self, bytes: &[u8]) {
        if self.overflow {
            return;
        }
        let need = bytes.len() as u64;
        if self.pos + need > self.tail + self.ring.cap {
            // Our view of the consumer may be stale; refresh before giving up.
            self.tail = self.ring.tail.0.load(Acquire);
            if self.pos + need > self.tail + self.ring.cap {
                self.overflow = true;
                return;
            }
        }
        for (i, &b) in bytes.iter().enumerate() {
            self.ring.buf[((self.pos + i as u64) & self.ring.mask) as usize].store(b, Relaxed);
        }
        self.pos += need;
    }
}

/// The producer end of one per-thread log ring.
///
/// Create it with [`Logger::handle`](crate::Logger::handle) and use it from a
/// single thread. It is [`Send`] (create it on one thread, move it to the
/// worker) but not [`Sync`]: sharing `&LogHandle` between threads does not
/// compile, because the ring has exactly one producer.
pub struct LogHandle {
    ring: Arc<Ring>,
    writer: Thread,
    /// Somebody wants to know the level of a line: a digit goes before each.
    levels: bool,
    /// The syslog tag of the lines (empty: the tag of the logger).
    tag: Box<[u8]>,
    /// Producer-private mirror of `ring.head`.
    head: Cell<u64>,
    /// Producer's cached copy of `ring.tail`.
    tail_cache: Cell<u64>,
    /// Commits since the last writer wake-up, for rate limiting.
    commits_since_wake: Cell<u32>,
    /// True while a `log` call is formatting; a nested call is dropped.
    busy: Cell<bool>,
}

/// Ends the structured data of a line in a ring when syslog targets are there. The writer splits
/// the line here. No formatter writes it, since control bytes are always escaped.
pub(crate) const SD_SEP: u8 = 0x1e;

/// Ends the syslog tag of a line in a ring, after the level and before the structured data.
pub(crate) const TAG_SEP: u8 = 0x1f;

/// Longest tag of a handle; a longer one is cut.
const TAG_MAX: usize = 64;

/// Commits between two wake-ups of the writer. Bounds the cost of `unpark`
/// (a futex syscall when the writer is parked) on the producer path.
const WAKE_EVERY_COMMITS: u32 = 64;

impl LogHandle {
    pub(crate) fn new(ring: Arc<Ring>, writer: Thread, levels: bool, tag: &str) -> Self {
        // A tag cannot end a line or a field: other bytes become `_`.
        let tag = tag
            .bytes()
            .take(TAG_MAX)
            .map(|b| if (0x21..0x7f).contains(&b) && b != SD_SEP && b != TAG_SEP { b } else { b'_' })
            .collect();
        LogHandle {
            ring,
            writer,
            tag,
            levels,
            head: Cell::new(0),
            tail_cache: Cell::new(0),
            commits_since_wake: Cell::new(0),
            busy: Cell::new(false),
        }
    }

    /// [`log_at`](Self::log_at) the level `info`.
    pub fn log(&self, f: impl FnOnce(&mut LineBuf<'_>)) {
        self.log_at(Level::Info, f);
    }

    /// Formats one line into this handle's ring and publishes it. A newline is
    /// appended automatically. Only syslog targets are told the level.
    ///
    /// This never blocks and never allocates. If the ring has no room for the
    /// whole line, the line is discarded and [`dropped`](Self::dropped) is
    /// incremented. Lines logged after the [`Logger`](crate::Logger) has been
    /// dropped are discarded the same way.
    ///
    /// A `log` call on the same handle from inside the closure is dropped
    /// (counted), so two lines can never interleave in the ring.
    pub fn log_at(&self, level: Level, f: impl FnOnce(&mut LineBuf<'_>)) {
        self.log_sd_at(level, |_| {}, f);
    }

    /// Whether the syslog targets are there to get structured data. Only then is the `sd`
    /// closure of [`log_sd_at`](Self::log_sd_at) called; rendering it is otherwise wasted.
    pub fn wants_sd(&self) -> bool {
        self.levels
    }

    /// As [`log_at`](Self::log_at), with the structured data of the line first. `sd` writes the
    /// RFC 5424 SD, such as `[id@1 k="v"]`, and is not called when there are no syslog targets.
    /// It must not write LF or the separator byte `0x1e`: the log escapes of the formatters
    /// already keep control bytes out.
    pub fn log_sd_at(
        &self,
        level: Level,
        sd: impl FnOnce(&mut LineBuf<'_>),
        f: impl FnOnce(&mut LineBuf<'_>),
    ) {
        let ring: &Ring = &self.ring;
        if ring.closed.load(Relaxed) || self.busy.get() {
            ring.dropped.fetch_add(1, Relaxed);
            return;
        }
        struct BusyGuard<'a>(&'a Cell<bool>);
        impl Drop for BusyGuard<'_> {
            fn drop(&mut self) {
                self.0.set(false);
            }
        }
        self.busy.set(true);
        let _busy = BusyGuard(&self.busy);
        let mut lb = LineBuf {
            target: Target::Ring(RingCursor::new(
                ring,
                self.head.get(),
                self.tail_cache.get(),
            )),
        };
        if self.levels {
            lb.put(&[b'0' + level as u8]);
            lb.put(&self.tag);
            lb.put(&[TAG_SEP]);
            sd(&mut lb);
            lb.put(&[SD_SEP]);
        }
        f(&mut lb);
        lb.put(b"\n");
        drop(_busy);
        let Target::Ring(cur) = lb.target else {
            unreachable!("log() always formats into the ring");
        };
        self.tail_cache.set(cur.tail);
        if cur.overflow {
            ring.dropped.fetch_add(1, Relaxed);
            return;
        }
        self.head.set(cur.pos);
        ring.head.0.store(cur.pos, Release);
        self.maybe_wake(cur.pos);
    }

    /// Number of lines this handle has dropped since it was created.
    pub fn dropped(&self) -> u64 {
        self.ring.dropped.load(Relaxed)
    }

    /// Wakes the writer when the ring is more than a quarter full, at most
    /// once per [`WAKE_EVERY_COMMITS`] commits.
    fn maybe_wake(&self, head: u64) {
        let n = self.commits_since_wake.get().wrapping_add(1);
        self.commits_since_wake.set(n);
        if n < WAKE_EVERY_COMMITS {
            return;
        }
        let threshold = self.ring.cap / 4;
        // The cached tail is never ahead of the real one, so this estimate
        // of the occupancy is an upper bound.
        if head - self.tail_cache.get() <= threshold {
            return;
        }
        self.tail_cache.set(self.ring.tail.0.load(Acquire));
        if head - self.tail_cache.get() <= threshold {
            return;
        }
        self.commits_since_wake.set(0);
        self.writer.unpark();
    }
}
