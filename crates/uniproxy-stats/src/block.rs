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
    /// Counts the clears of the maxima (`clear counters`); shared by all blocks of a registry.
    clears: Arc<AtomicU64>,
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
    /// Creates a block with `slots` zeroed slots.
    #[cfg(test)]
    pub(crate) fn new(slots: usize) -> Self {
        Self::sharing(slots, Arc::new(AtomicU64::new(0)))
    }

    pub(crate) fn sharing(slots: usize, clears: Arc<AtomicU64>) -> Self {
        let lines = slots.div_ceil(SLOTS_PER_LINE).max(1);
        Self {
            lines: (0..lines)
                .map(|_| Line(std::array::from_fn(|_| AtomicU64::new(0))))
                .collect(),
            clears,
        }
    }

    /// The clear that the maxima are kept under now, in the low 32 bits.
    #[inline]
    pub(crate) fn clears(&self) -> u32 {
        self.clears.load(Relaxed) as u32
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
