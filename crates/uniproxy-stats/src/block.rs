//! Slot storage: a copy of the counters for every thread, padded so threads never share a cache
//! line.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::{Acquire, Relaxed, Release}};

/// Slots per 128-byte line. 128 bytes covers the adjacent-line prefetcher on x86
/// and the 128-byte lines of Apple silicon.
const SLOTS_PER_LINE: usize = 16;

/// One cache-line-aligned group of slots. Because the element is 128-byte aligned,
/// a `Box<[Line]>` starts on a line boundary and ends on one, so no other
/// allocation can share a line with it.
#[repr(C, align(128))]
struct Line([AtomicU64; SLOTS_PER_LINE]);

/// The same slots for every thread. A thread writes only its own copy; anyone reads all of them.
pub(crate) struct Block {
    lines: Box<[Line]>,
    /// From the copy of one thread to that of the next, in slots: whole lines.
    stride: usize,
    threads: usize,
    /// Counts the clears of the maxima (`clear counters`); shared by all blocks of a registry.
    clears: Arc<AtomicU64>,
    /// The sums of the cumulative slots when they were last cleared; see `clear.rs`.
    cleared: Box<[AtomicU64]>,
}

/// A maximum slot holds the clear it was kept under in its upper half, and the maximum in its
/// lower half. A maximum of an older clear is not the current one; see `Reader::most`.
pub(crate) fn pack_most(clears: u32, most: u32) -> u64 {
    (u64::from(clears) << 32) | u64::from(most)
}

pub(crate) fn unpack_most(slot: u64) -> (u32, u32) {
    ((slot >> 32) as u32, slot as u32)
}

/// Keeps `value` in the maximum slot `slot` if it is more than the kept one of the current clear.
/// Owner-only.
#[inline]
pub(crate) fn keep_most(block: &Block, slot: usize, value: u64) {
    let clears = block.clears();
    let (kept, most) = unpack_most(block.read(slot));
    let most = if kept == clears { u64::from(most) } else { 0 };
    if value > most {
        block.store_owner(slot, pack_most(clears, value.min(u64::from(u32::MAX)) as u32));
    }
}

impl Block {
    /// `slots` zeroed slots for each of `threads`.
    pub(crate) fn new(slots: usize, threads: usize, clears: Arc<AtomicU64>) -> Self {
        let lines = slots.div_ceil(SLOTS_PER_LINE).max(1);
        let zeroed = |n| (0..n).map(|_| AtomicU64::new(0)).collect();
        Self {
            lines: (0..lines * threads).map(|_| Line(std::array::from_fn(|_| AtomicU64::new(0)))).collect(),
            stride: lines * SLOTS_PER_LINE,
            threads,
            clears,
            cleared: zeroed(slots),
        }
    }

    pub(crate) fn threads(&self) -> usize {
        self.threads
    }

    /// The clear that the maxima are kept under now, in the low 32 bits.
    #[inline]
    pub(crate) fn clears(&self) -> u32 {
        self.clears.load(Relaxed) as u32
    }

    /// Where the copy of `thread` begins. All that takes the number of a slot below takes it with
    /// this added; what takes a `slot` of all threads says so.
    #[inline]
    pub(crate) fn copy_of(&self, thread: usize) -> usize {
        assert!(thread < self.threads, "a thread of another registry");
        thread * self.stride
    }

    #[inline]
    fn slot(&self, i: usize) -> &AtomicU64 {
        &self.lines[i / SLOTS_PER_LINE].0[i % SLOTS_PER_LINE]
    }

    /// Reads slot `i` for aggregation. `Relaxed` is enough: each slot is
    /// monotonic under its single writer, and aggregation tolerates skew.
    #[inline]
    pub(crate) fn read(&self, i: usize) -> u64 {
        self.slot(i).load(Relaxed)
    }

    /// Adds `n` (wrapping) to slot `i`.
    ///
    /// Only the owning thread may call this. A plain `load` followed by `store` is
    /// correct with one writer and avoids a locked read-modify-write, which costs
    /// several times more on x86 and ARM. Two writers would lose updates.
    #[inline]
    pub(crate) fn add_owner(&self, i: usize, n: u64) {
        let s = self.slot(i);
        s.store(s.load(Relaxed).wrapping_add(n), Relaxed);
    }

    /// Stores `v` into slot `i`. Owner-only, same rules as [`Block::add_owner`].
    #[inline]
    pub(crate) fn store_owner(&self, i: usize, v: u64) {
        self.slot(i).store(v, Relaxed);
    }

    /// `slot` in the copy of every thread.
    pub(crate) fn each(&self, slot: usize) -> impl Iterator<Item = usize> {
        (0..self.threads).map(move |t| self.copy_of(t) + slot)
    }

    /// `slot` over all threads.
    pub(crate) fn sum(&self, slot: usize) -> u64 {
        self.each(slot).fold(0, |sum, i| sum.wrapping_add(self.read(i)))
    }

    /// A cumulative `slot` over all threads, since it was last cleared.
    pub(crate) fn since_cleared(&self, slot: usize) -> u64 {
        // First what is taken away: whoever sees it sees no slot older than the clearing did, so
        // that the difference is not below zero.
        let cleared = self.cleared[slot].load(Acquire);
        self.sum(slot).wrapping_sub(cleared)
    }

    /// Adds `value` to what a cumulative `slot` shows, as if it had been counted before: the base
    /// of the slot moves down by it. Owner-only, and only before any traffic.
    pub(crate) fn preload(&self, slot: usize, value: u64) {
        let base = self.cleared[slot].load(Relaxed);
        self.cleared[slot].store(base.wrapping_sub(value), Release);
    }

    /// Makes a cumulative `slot` start again from zero.
    pub(crate) fn clear(&self, slot: usize) {
        // Pairs with `since_cleared`.
        self.cleared[slot].store(self.sum(slot), Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_are_128_byte_aligned() {
        assert_eq!(std::mem::align_of::<Line>(), 128);
        assert_eq!(std::mem::size_of::<Line>(), 128);
        let b = Block::new(33, 2, Arc::default());
        assert_eq!(b.lines.len(), 6);
        assert_eq!(b.lines.as_ptr() as usize % 128, 0);
        assert_eq!((b.copy_of(1), b.copy_of(1) % SLOTS_PER_LINE), (48, 0), "no line has slots of two threads");
    }

    #[test]
    fn owner_add_and_store() {
        let b = Block::new(20, 1, Arc::default());
        b.add_owner(19, 5);
        b.add_owner(19, 2);
        assert_eq!(b.read(19), 7);
        b.store_owner(0, 9);
        assert_eq!(b.read(0), 9);
        b.add_owner(0, u64::MAX);
        assert_eq!(b.read(0), 8, "wrapping add for gauges");
    }
}
