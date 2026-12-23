//! Per-thread sliding-window event rate over one second, as three slots:
//! `[bucket start, previous bucket count, current bucket count]`.
//!
//! The arithmetic is HAProxy's two-bucket approximation (`freq_ctr`). With `P` the
//! period and `e` the time since the current bucket started, the scaled total is
//!
//! ```text
//! e < P       : prev * (P - e) + curr * P
//! P <= e < 2P : curr * (2P - e)
//! e >= 2P     : 0
//! ```
//!
//! One event contributes `P`, so `total / P` is the rate. Each thread keeps its
//! own window, and the snapshot adds the thread totals before dividing. This
//! gives the rate of all threads together.
//!
//! Only the owning thread writes a window. A concurrent snapshot may read a
//! bucket rotation half-way, so the rate may be off by one bucket for that read.
//! Rates are estimates, so this is accepted and nothing else depends on it.

use crate::block::{Block, keep_most};

/// Window length in milliseconds (HAProxy reports "over the last elapsed second").
pub(crate) const PERIOD_MS: u64 = 1_000;

/// Slots used by one window: the bucket start, the previous bucket, the current bucket, and the
/// most the rate has been (see `block::keep_most`).
pub(crate) const SLOTS: usize = 4;

/// Records `n` events at `now_ms` into the window at slots `at..at + 4`, and keeps its most.
/// Owner-only.
pub(crate) fn record(block: &Block, at: usize, now_ms: u64, n: u64) {
    rotate(block, at, now_ms, n);
    keep_most(block, at + 3, total(block, at, now_ms) / PERIOD_MS);
}

fn rotate(block: &Block, at: usize, now_ms: u64, n: u64) {
    let start = block.read(at);
    let elapsed = now_ms.saturating_sub(start);
    if elapsed < PERIOD_MS {
        block.add_owner(at + 2, n);
        return;
    }
    // Rotate. Idle for two or more periods means the old bucket is out of the
    // window, so restart the window at `now`.
    let (prev, new_start) = if elapsed < 2 * PERIOD_MS {
        (block.read(at + 2), start + PERIOD_MS)
    } else {
        (0, now_ms)
    };
    block.store_owner(at + 1, prev);
    block.store_owner(at + 2, n);
    block.store_owner(at, new_start);
}

/// Scaled total for this thread at `now_ms`. Divide by [`PERIOD_MS`] for a rate.
pub(crate) fn total(block: &Block, at: usize, now_ms: u64) -> u64 {
    let start = block.read(at);
    let prev = block.read(at + 1);
    let curr = block.read(at + 2);
    total_at(PERIOD_MS, now_ms.saturating_sub(start), prev, curr)
}

/// The two-bucket formula, shared with the tests.
fn total_at(p: u64, e: u64, prev: u64, curr: u64) -> u64 {
    if e < p {
        prev.saturating_mul(p - e)
            .saturating_add(curr.saturating_mul(p))
    } else if e < 2 * p {
        curr.saturating_mul(2 * p - e)
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formula_matches_the_three_regions() {
        assert_eq!(total_at(1000, 0, 0, 10), 10_000);
        assert_eq!(total_at(1000, 500, 4, 10), 4 * 500 + 10_000);
        assert_eq!(total_at(1000, 1500, 4, 10), 10 * 500);
        assert_eq!(total_at(1000, 2000, 4, 10), 0);
    }

    #[test]
    fn single_thread_window() {
        let b = Block::new(SLOTS, 1, Default::default());
        record(&b, 0, 0, 10);
        assert_eq!(total(&b, 0, 500) / PERIOD_MS, 10);
        // A second bucket one period later: the first 10 now weigh 0.5 each.
        record(&b, 0, 1_000, 4);
        assert_eq!(total(&b, 0, 1_000) / PERIOD_MS, 14);
        // prev 10 * 0.5 + curr 4 * 1.0 at 1.5 s.
        assert_eq!(total(&b, 0, 1_500) / PERIOD_MS, 9);
        // Idle for two periods: everything expired.
        assert_eq!(total(&b, 0, 3_000), 0);
    }
}
