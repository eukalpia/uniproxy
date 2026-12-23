//! Slot storage for one event-loop thread, padded so threads never share a cache line.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

/// Slots per 128-byte line. 128 bytes covers the adjacent-line prefetcher on x86
/// and the 128-byte lines of Apple silicon.
const SLOTS_PER_LINE: usize = 16;

/// One cache-line-aligned group of slots. Because the element is 128-byte aligned,
/// a `Box<[Line]>` starts on a line boundary and ends on one, so no other
/// allocation can share a line with it.
#[repr(C, align(128))]
struct Line([AtomicU64; SLOTS_PER_LINE]);

/// All slots of one thread. Written only by the owning thread, read by anyone.
pub(crate) struct Block {
    lines: Box<[Line]>,
}

impl Block {
    /// Creates a block with `slots` zeroed slots.
    pub(crate) fn new(slots: usize) -> Self {
        let lines = slots.div_ceil(SLOTS_PER_LINE).max(1);
        Self {
            lines: (0..lines)
                .map(|_| Line(std::array::from_fn(|_| AtomicU64::new(0))))
                .collect(),
        }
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
}

/// Slot `i` over all threads.
pub(crate) fn sum(blocks: &[Arc<Block>], i: usize) -> u64 {
    blocks.iter().fold(0, |sum, b| sum.wrapping_add(b.read(i)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_are_128_byte_aligned() {
        assert_eq!(std::mem::align_of::<Line>(), 128);
        assert_eq!(std::mem::size_of::<Line>(), 128);
        let b = Block::new(33);
        assert_eq!(b.lines.len(), 3);
        assert_eq!(b.lines.as_ptr() as usize % 128, 0);
    }

    #[test]
    fn owner_add_and_store() {
        let b = Block::new(20);
        b.add_owner(19, 5);
        b.add_owner(19, 2);
        assert_eq!(b.read(19), 7);
        b.store_owner(0, 9);
        assert_eq!(b.read(0), 9);
        b.add_owner(0, u64::MAX);
        assert_eq!(b.read(0), 8, "wrapping add for gauges");
    }
}
