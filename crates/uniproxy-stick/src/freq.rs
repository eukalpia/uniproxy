//! Sliding-window event counter: HAProxy's two-bucket `freq_ctr` approximation.
//!
//! State is two buckets of counts and the start time of the current bucket.
//! A read at time `now` with elapsed `e = now - start` in the current bucket
//! reports
//!
//! ```text
//! e < P       : total = prev * (P - e) + curr * P
//! P <= e < 2P : total = curr * (2P - e)          (curr becomes the "previous" bucket)
//! e >= 2P     : total = 0
//! ```
//!
//! and `rate = total / P` events per period. `total` is scaled by `P` so it stays an
//! integer: one event contributes `P`. The weight of the previous bucket falls
//! linearly from 1 to 0 across the period, so the estimate tracks a sliding window
//! of length `P` to within one bucket of error.

use std::hint;
use std::sync::atomic::{AtomicU64, Ordering, fence};
use std::time::Duration;

/// Top bit of `tick`: set while a rotation is in progress.
const ROTATING: u64 = 1 << 63;

/// Upper bound on the period, keeps `2 * period` far from overflow.
const MAX_PERIOD_MS: u64 = 1 << 40;

/// Lock-free sliding-window event rate over a fixed period.
///
/// All methods take the current time in milliseconds of a monotonic clock. The
/// counter never reads a clock itself, so tests control time exactly. Times that
/// go backwards are clamped to the start of the current bucket.
///
/// Concurrency: [`add`](Self::add) is one atomic `fetch_add` unless the bucket has
/// to rotate. Rotation claims a bit in `tick` with a CAS, swaps the buckets and
/// releases the bit. Readers retry while the bit is set or `tick` changed during
/// the read, so they never see a half-rotated pair. Events are never lost. An
/// event racing with a rotation may land in the neighbouring bucket, which
/// shifts it by at most one bucket.
#[derive(Debug)]
pub struct FreqCounter {
    period_ms: u64,
    /// Start of the current bucket (ms). Bit 63 is the rotation lock.
    tick: AtomicU64,
    /// Generation bumped while `ROTATING` is held, so readers retry if a snapshot
    /// overwrites the buckets with the same `tick` value.
    seq: AtomicU64,
    /// Events in the current bucket.
    curr: AtomicU64,
    /// Events in the previous bucket.
    prev: AtomicU64,
}

impl FreqCounter {
    /// Creates an empty counter over `period`.
    ///
    /// # Panics
    /// Panics if `period` is shorter than 1 ms or longer than about 34 years.
    pub fn new(period: Duration) -> Self {
        let period_ms = u64::try_from(period.as_millis()).unwrap_or(u64::MAX);
        assert!(
            (1..=MAX_PERIOD_MS).contains(&period_ms),
            "frequency counter period must be between 1 ms and {MAX_PERIOD_MS} ms, got {period:?}"
        );
        Self {
            period_ms,
            tick: AtomicU64::new(0),
            seq: AtomicU64::new(0),
            curr: AtomicU64::new(0),
            prev: AtomicU64::new(0),
        }
    }

    /// Period length in milliseconds.
    pub fn period_ms(&self) -> u64 {
        self.period_ms
    }

    /// Events in the current bucket, as HAProxy's `curr_ctr`.
    pub fn current(&self) -> u64 {
        self.curr.load(Ordering::Relaxed)
    }

    /// Records `n` events at time `now_ms`.
    pub fn add(&self, now_ms: u64, n: u64) {
        let now_ms = now_ms & !ROTATING;
        let t = self.tick.load(Ordering::Acquire);
        if t & ROTATING == 0 && now_ms.saturating_sub(t) < self.period_ms {
            self.curr.fetch_add(n, Ordering::Relaxed);
            return;
        }
        self.add_slow(now_ms, n);
    }

    /// Slow path: the bucket must rotate (or a rotation is in progress).
    #[cold]
    fn add_slow(&self, now_ms: u64, n: u64) {
        let now_ms = now_ms & !ROTATING;
        let p = self.period_ms;
        loop {
            let t = self.tick.load(Ordering::Acquire);
            if t & ROTATING != 0 {
                hint::spin_loop();
                continue;
            }
            if now_ms.saturating_sub(t) < p {
                // Another thread rotated to a bucket that covers `now_ms`.
                self.curr.fetch_add(n, Ordering::Relaxed);
                return;
            }
            if self
                .tick
                .compare_exchange_weak(t, t | ROTATING, Ordering::Acquire, Ordering::Relaxed)
                .is_err()
            {
                continue;
            }
            // The rotation bit is visible before any bucket write below.
            fence(Ordering::Release);
            let mut start = t.saturating_add(p);
            // Swapping in `n` keeps concurrent fetch_adds, each lands in exactly one bucket.
            let mut prev = self.curr.swap(n, Ordering::Relaxed);
            if start & ROTATING != 0 || now_ms.saturating_sub(start) >= p {
                // Idle for two or more periods: the old bucket is outside the window.
                prev = 0;
                start = now_ms;
            }
            self.prev.store(prev, Ordering::Relaxed);
            self.seq.fetch_add(1, Ordering::Release);
            // Top bit is the rotation flag; clearing it ensures no timestamp locks the counter.
            self.tick.store(start & !ROTATING, Ordering::Release);
            return;
        }
    }

    /// Consistent `(bucket start, prev, curr)` read, retried across rotations and snapshots.
    fn load(&self) -> (u64, u64, u64) {
        loop {
            let s1 = self.seq.load(Ordering::Acquire);
            let t1 = self.tick.load(Ordering::Acquire);
            if t1 & ROTATING != 0 {
                hint::spin_loop();
                continue;
            }
            let prev = self.prev.load(Ordering::Relaxed);
            let curr = self.curr.load(Ordering::Relaxed);
            fence(Ordering::Acquire);
            let t2 = self.tick.load(Ordering::Acquire);
            let s2 = self.seq.load(Ordering::Relaxed);
            if t1 == t2 && s1 == s2 {
                return (t1, prev, curr);
            }
        }
    }

    /// Sliding-window total scaled by the period: `rate * period_ms`, one event
    /// counts `period_ms`.
    pub fn total(&self, now_ms: u64) -> u64 {
        let now_ms = now_ms & !ROTATING;
        let (start, prev, curr) = self.load();
        total_at(self.period_ms, now_ms.saturating_sub(start), prev, curr)
    }

    /// Events per period at `now_ms`, floored, saturating at `u32::MAX`.
    pub fn rate(&self, now_ms: u64) -> u32 {
        let r = self.total(now_ms) / self.period_ms;
        u32::try_from(r).unwrap_or(u32::MAX)
    }

    /// Smallest delay `d` (ms) such that `total(now_ms + d) <= target`, assuming
    /// no further events. Returns 0 if the total is already at or below `target`.
    ///
    /// The total is continuous and non-increasing in time, so the answer is found
    /// by solving the linear pieces, with no search. Used for `Retry-After`.
    pub fn ms_until_total_at_most(&self, now_ms: u64, target: u64) -> u64 {
        let now_ms = now_ms & !ROTATING;
        let p = self.period_ms;
        let (start, prev, curr) = self.load();
        let e = now_ms.saturating_sub(start);
        if total_at(p, e, prev, curr) <= target {
            return 0;
        }
        // First piece, e' in [e, p): prev * (p - e') + curr * p <= target.
        // Solvable only if curr * p <= target and prev > 0.
        if prev > 0 && curr.saturating_mul(p) <= target {
            let slack = target - curr * p;
            let e1 = p.saturating_sub(slack / prev);
            if e1 > e {
                return e1 - e;
            }
        }
        // Second piece, e' in [p, 2p): curr * (2p - e') <= target.
        // Here curr > 0, otherwise the total would already be within target.
        debug_assert!(curr > 0);
        let e2 = (2 * p).saturating_sub(target / curr).max(p);
        e2.saturating_sub(e)
    }
}

/// A counter's state as peers carry it: the start of the current bucket and the events in
/// the current and previous buckets. Same fields as `uniproxy-peers`' `Freq`. Counts are
/// `u32` on the wire, so the bucket values saturate at `u32::MAX` when read.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FreqSnapshot {
    /// Start of the current bucket, milliseconds.
    pub tick_ms: u64,
    /// Events in the current bucket.
    pub curr: u32,
    /// Events in the previous bucket.
    pub prev: u32,
}

impl FreqCounter {
    /// The stored state, for peers. Values above `u32::MAX` are clamped.
    pub fn snapshot(&self) -> FreqSnapshot {
        self.snapshot_in(1)
    }

    /// The same, counted in blocks of `block`.
    pub(crate) fn snapshot_in(&self, block: u32) -> FreqSnapshot {
        let (start, prev, curr) = self.load();
        let blocks = |n: u64| u32::try_from(n / u64::from(block.max(1))).unwrap_or(u32::MAX);
        FreqSnapshot { tick_ms: start, curr: blocks(curr), prev: blocks(prev) }
    }

    /// Replaces the stored state, as received from a peer. Intended for a counter that
    /// only the caller writes (stick-table entries are written under their shard lock).
    pub fn set_snapshot(&self, s: FreqSnapshot) {
        self.set_snapshot_of(s, 1);
    }

    /// The same for a state that is counted in blocks of `block`.
    pub(crate) fn set_snapshot_of(&self, s: FreqSnapshot, block: u32) {
        // Wait out a rotation in progress, then write the buckets before the tick, so a
        // reader that sees the new tick sees the new counts (same order as a rotation).
        loop {
            let t = self.tick.load(Ordering::Acquire);
            if t & ROTATING == 0
                && self
                    .tick
                    .compare_exchange_weak(t, t | ROTATING, Ordering::Acquire, Ordering::Relaxed)
                    .is_ok()
            {
                break;
            }
            hint::spin_loop();
        }
        fence(Ordering::Release);
        let block = u64::from(block);
        self.curr.store(u64::from(s.curr) * block, Ordering::Relaxed);
        self.prev.store(u64::from(s.prev) * block, Ordering::Relaxed);
        self.seq.fetch_add(1, Ordering::Release);
        // The top bit is the rotation flag: a tick that has it would stop every reader.
        self.tick.store(s.tick_ms & !ROTATING, Ordering::Release);
    }

    /// Sliding-window total at `now_ms` with HAProxy's flapping correction, as
    /// `read_freq_ctr_period` computes it (`pend = -1` in `freq_ctr.c`): when nothing
    /// happened in the current bucket and the previous one holds at most one event, the
    /// total is `prev * period`, so a single event reads as one per period instead of
    /// flapping to zero.
    pub fn total_flap(&self, now_ms: u64) -> u64 {
        let now_ms = now_ms & !ROTATING;
        // Transcription of `_freq_ctr_total_from_values` with pend = -1, signed like the C.
        let p = i128::from(self.period_ms);
        let (start, prev, curr) = self.load();
        let mut remain = p - i128::from(now_ms.saturating_sub(start));
        let mut past = i128::from(prev);
        let mut cur = i128::from(curr);
        if remain < 0 {
            remain += p;
            past = if remain >= 0 { cur } else { 0 };
            cur = 0;
        }
        let total = if cur == 0 && past <= 1 {
            past * p
        } else {
            past * remain + cur * p
        };
        u64::try_from(total).unwrap_or(u64::MAX)
    }

    /// Events per period at `now_ms` with the flapping correction. This is the value a
    /// stick-table `*_rate` data type reports. [`rate`](Self::rate) is the raw floor.
    pub fn read_rate(&self, now_ms: u64) -> u32 {
        u32::try_from(self.read_wide_rate(now_ms)).unwrap_or(u32::MAX)
    }

    /// The same where 32 bits may not do: bytes per hour, for example.
    pub fn read_wide_rate(&self, now_ms: u64) -> u64 {
        self.total_flap(now_ms) / self.period_ms
    }
}

/// Total (scaled by `p`) for `e` ms elapsed since the current bucket started, given
/// the two buckets as stored. Shared by the reader and the retry solver.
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
