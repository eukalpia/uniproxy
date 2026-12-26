//! FreqCounter: scripted timelines, a non-atomic reference model of HAProxy's
//! two-bucket formula, proptest over random timelines, and contention.

use proptest::prelude::*;
use std::sync::Arc;
use std::thread;
use std::time::Duration;
use uniproxy_stick::FreqCounter;

const P: u64 = 1000;

/// Single-threaded reference of HAProxy's `update_freq_ctr_period` (rotation) and
/// `_freq_ctr_total_from_values` (read, with `pend = 0`, no flapping correction).
/// Written in HAProxy's signed `remain` form so it is not a copy of the
/// implementation's unsigned regime split.
#[derive(Default)]
struct RefFreq {
    start: u64,
    curr: u64,
    prev: u64,
}

impl RefFreq {
    fn add(&mut self, now: u64, n: u64) {
        let now = now.max(self.start);
        if now - self.start < P {
            self.curr += n;
            return;
        }
        self.prev = self.curr;
        self.curr = n;
        self.start += P;
        if now - self.start >= P {
            self.prev = 0;
            self.start = now;
        }
    }

    fn total(&self, now: u64) -> u64 {
        let now = now.max(self.start);
        let mut remain = self.start as i128 + P as i128 - now as i128;
        let mut past = self.prev as i128;
        let mut curr = self.curr as i128;
        if remain < 0 {
            remain += P as i128;
            past = if remain >= 0 { curr } else { 0 };
            curr = 0;
        }
        u64::try_from(past * remain + curr * P as i128).unwrap()
    }
}

fn counter() -> FreqCounter {
    FreqCounter::new(Duration::from_millis(P))
}

#[test]
fn steady_100_per_second_reads_100() {
    let c = counter();
    let mut m = RefFreq::default();
    for i in 0..300u64 {
        let t = i * 10;
        c.add(t, 1);
        m.add(t, 1);
        assert_eq!(c.total(t), m.total(t), "at t={t}");
    }
    let r = c.rate(3000);
    assert_eq!(c.total(3000), m.total(3000));
    assert!((99..=101).contains(&r), "steady 100/s read {r}");
}

#[test]
fn burst_is_flat_in_its_own_period_then_decays_linearly() {
    let c = counter();
    c.add(0, 1000);
    // Inside the bucket that holds the burst the window reports the full burst.
    for t in [0u64, 1, 500, 999] {
        assert_eq!(c.rate(t), 1000, "t={t}");
    }
    // One period later the burst weighs (2P - e) / P, falling linearly to 0 at 2P.
    for x in [0u64, 1, 250, 500, 999, 1000] {
        assert_eq!(c.rate(P + x), (1000 - x) as u32, "x={x}");
    }
    assert_eq!(c.rate(2 * P + 1), 0);
}

#[test]
fn period_boundary_events_land_in_the_right_bucket() {
    let c = counter();
    c.add(999, 10);
    c.add(P, 1); // first event of the next period rotates the buckets
    assert_eq!(c.total(P), 10 * P + P); // prev 10 with full weight, curr 1
    assert_eq!(c.total(2 * P - 1), 10 + P); // prev 10 with weight 1/P, curr 1
    assert_eq!(c.total(2 * P), P); // prev has aged out, only curr 1 remains
    assert_eq!(c.rate(2 * P), 1);
    assert_eq!(c.rate(2 * P + 1), 0); // 999/1000 floors to 0
}

#[test]
fn long_silence_reads_zero() {
    let c = counter();
    c.add(0, 500);
    assert_eq!(c.total(2 * P - 1), 500);
    assert_eq!(c.total(2 * P), 0);
    assert_eq!(c.total(10 * P), 0);
}

#[test]
fn reads_before_bucket_start_are_clamped() {
    let c = counter();
    c.add(5000, 7);
    assert_eq!(c.total(4000), c.total(5000));
    c.add(4000, 1); // regressed clock lands in the current bucket
    assert_eq!(c.total(5000), 8 * P);
}

#[test]
fn rate_is_total_over_period_floored() {
    let c = counter();
    c.add(0, 3);
    assert_eq!(c.period_ms(), P);
    assert_eq!(c.rate(0), 3);
}

#[derive(Debug, Clone)]
enum Op {
    Add { dt: u64, n: u64 },
    Read { ahead: u64 },
}

fn op_strategy() -> impl Strategy<Value = Op> {
    prop_oneof![
        3 => (0u64..=1500, 0u64..=5).prop_map(|(dt, n)| Op::Add { dt, n }),
        1 => (0u64..=3000).prop_map(|ahead| Op::Read { ahead }),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Exact agreement with the reference model on random timelines, including reads
    /// at arbitrary offsets into the future and across several rotations.
    #[test]
    fn matches_reference_model(ops in proptest::collection::vec(op_strategy(), 1..400)) {
        let c = counter();
        let mut m = RefFreq::default();
        let mut now = 0u64;
        for op in ops {
            match op {
                Op::Add { dt, n } => {
                    now += dt;
                    c.add(now, n);
                    m.add(now, n);
                }
                Op::Read { ahead } => {
                    let t = now + ahead;
                    prop_assert_eq!(c.total(t), m.total(t));
                    prop_assert_eq!(c.rate(t), (m.total(t) / P) as u32);
                }
            }
            prop_assert_eq!(c.total(now), m.total(now));
        }
    }

    /// `ms_until_total_at_most` returns the smallest delay d with total(now + d) <= target.
    #[test]
    fn retry_delay_is_minimal(
        ops in proptest::collection::vec(op_strategy(), 1..200),
        target in 0u64..=(20 * P),
    ) {
        let c = counter();
        let mut m = RefFreq::default();
        let mut now = 0u64;
        for op in ops {
            if let Op::Add { dt, n } = op {
                now += dt;
                c.add(now, n);
                m.add(now, n);
            }
        }
        let d = c.ms_until_total_at_most(now, target);
        prop_assert!(m.total(now + d) <= target, "d={d} total={}", m.total(now + d));
        if d > 0 {
            prop_assert!(m.total(now + d - 1) > target, "d={d} not minimal");
        }
    }
}

#[test]
fn concurrent_adds_in_one_period_are_not_lost() {
    let c = Arc::new(counter());
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let c = Arc::clone(&c);
            thread::spawn(move || {
                for _ in 0..10_000 {
                    c.add(500, 1);
                    let _ = c.rate(500);
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(c.rate(500), 80_000);
    assert_eq!(c.total(500), 80_000 * P);
}

#[test]
fn rotation_under_contention_stays_bounded() {
    // Threads add while a clock advances across many periods. Exact conservation is
    // not expected (old buckets age out); the test checks progress, no panic, and
    // that the window never reports more than was added.
    let c = Arc::new(counter());
    let clock = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let adds_per_thread = 20_000u64;
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let c = Arc::clone(&c);
            let clock = Arc::clone(&clock);
            thread::spawn(move || {
                for _ in 0..adds_per_thread {
                    let t = clock.load(std::sync::atomic::Ordering::Acquire);
                    c.add(t, 1);
                }
            })
        })
        .collect();
    for step in 1..=5_000u64 {
        clock.store(step, std::sync::atomic::Ordering::Release);
        let _ = c.total(step);
    }
    for h in handles {
        h.join().unwrap();
    }
    let added = 8 * adds_per_thread;
    assert!(c.total(5_000) <= added * P);
}

/// A peer's tick with the rotation bit (bit 63) set: `set_snapshot` must clear it, so that the
/// counter rotates and reads again. Before the fix the reads spun forever.
#[test]
fn a_snapshot_with_the_rotation_bit_does_not_lock_the_counter() {
    use uniproxy_stick::FreqSnapshot;
    let c = Arc::new(counter());
    c.set_snapshot(FreqSnapshot { tick_ms: (1u64 << 63) | 5_000, curr: 3, prev: 1 });
    assert_eq!(c.snapshot().tick_ms, 5_000, "the rotation bit is not part of the tick");
    let (tx, rx) = std::sync::mpsc::channel();
    let worker = Arc::clone(&c);
    thread::spawn(move || {
        // Both a read and a rotation (an event in a later period).
        let read = worker.read_rate(5_500);
        worker.add(9_000, 2);
        let _ = tx.send((read, worker.read_rate(9_000)));
    });
    let (read, later) = rx.recv_timeout(Duration::from_secs(5)).expect("the counter returned, it is not locked");
    assert!(read > 0 || later > 0);
}

#[test]
fn add_with_high_bit_timestamp_does_not_lock_the_counter() {
    let c = Arc::new(counter());
    let (tx, rx) = std::sync::mpsc::channel();
    let worker = Arc::clone(&c);
    thread::spawn(move || {
        worker.add((1u64 << 63) | 5_000, 1);
        let r = worker.read_rate(5_000);
        let _ = tx.send(r);
    });
    let r = rx.recv_timeout(Duration::from_secs(2)).expect("counter must not lock when bit 63 is set in now_ms");
    assert!(r >= 1);
}

#[test]
fn set_snapshot_with_same_tick_never_yields_a_torn_read() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use uniproxy_stick::FreqSnapshot;
    let c = Arc::new(counter());
    c.set_snapshot(FreqSnapshot { tick_ms: 5_000, curr: 10, prev: 10 });
    let stop = Arc::new(AtomicBool::new(false));
    let writer = {
        let c = Arc::clone(&c);
        let stop = Arc::clone(&stop);
        thread::spawn(move || {
            let mut flip = false;
            while !stop.load(Ordering::Relaxed) {
                let v = if flip { 10 } else { 90 };
                c.set_snapshot(FreqSnapshot { tick_ms: 5_000, curr: v, prev: v });
                flip = !flip;
            }
        })
    };
    for _ in 0..50_000 {
        let s = c.snapshot();
        assert_eq!(s.curr, s.prev, "torn snapshot: {s:?}");
    }
    stop.store(true, Ordering::Relaxed);
    writer.join().unwrap();
}
