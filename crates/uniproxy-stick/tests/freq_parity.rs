//! HAProxy's freq counter read path and the peers snapshot, with values worked out by hand
//! from `reference/haproxy/src/freq_ctr.c`:
//!
//! ```text
//! remain = tick + P - now
//! if remain < 0 { remain += P; past = (remain >= 0) ? curr : 0; curr = 0 }
//! read_freq_ctr_period (pend = -1):  if (!curr && past <= 1) total = past * P
//!                                    else total = past * remain + curr * P
//! rate = total / P
//! ```
//!
//! `rate()` in this crate is the raw total (no flapping correction) used by the limiter.
//! `read_rate()` is HAProxy's `read_freq_ctr_period`, which is what stick-table data reads use.

use std::time::Duration;

use uniproxy_stick::{FreqCounter, FreqSnapshot};

const P: u64 = 1000;

fn counter() -> FreqCounter {
    FreqCounter::new(Duration::from_millis(P))
}

#[test]
fn single_event_flaps_to_one_per_period_in_read_path() {
    // One event at t=0, P=1000.
    // t=1500: remain = 0+1000-1500 = -500 -> 500, past = 1, curr = 0.
    //   raw total = 1 * 500 = 500 -> raw rate 0;
    //   read path: !curr && past <= 1 -> total = 1 * 1000 -> rate 1.
    let c = counter();
    c.add(0, 1);
    assert_eq!(c.rate(1500), 0);
    assert_eq!(c.read_rate(1500), 1);
    // t=1999: remain = 1 -> past 1 -> still 1 in the read path.
    assert_eq!(c.read_rate(1999), 1);
    // t=2000: remain = 0 -> past = 1 -> 1.
    assert_eq!(c.read_rate(2000), 1);
    // t=2001: remain = -1 -> past = 0 -> 0.
    assert_eq!(c.read_rate(2001), 0);
}

#[test]
fn burst_read_path_matches_raw_when_past_is_above_one() {
    // Three events at t=0. At t=1500 past = 3, curr = 0: no flap correction.
    // total = 3 * 500 = 1500 -> rate 1, the same for both reads.
    let c = counter();
    c.add(0, 3);
    assert_eq!(c.rate(1500), 1);
    assert_eq!(c.read_rate(1500), 1);
    // t=1999: 3 * 1 = 3 -> 0.
    assert_eq!(c.read_rate(1999), 0);
    // Inside the first period the current bucket counts in full: 3 * 1000 / 1000 = 3.
    assert_eq!(c.read_rate(0), 3);
    assert_eq!(c.read_rate(999), 3);
}

#[test]
fn steady_rate_read_path_is_exact() {
    // Ten events at 0, 100, ..., 900 all land in the bucket that started at 0. Read at
    // t=1000 the bucket is one period old: its weight is (2P - e) / P = 1, so
    // total = curr * (2P - e) = 10 * 1000 = 10000 -> rate 10.
    let c = counter();
    for i in 0..10u64 {
        c.add(i * 100, 1);
    }
    assert_eq!(c.read_rate(1000), 10);
    assert_eq!(c.rate(1000), 10);
}

#[test]
fn snapshot_reports_tick_curr_and_prev_as_u32() {
    let c = counter();
    c.add(0, 5);
    c.add(1000, 7); // rotates: prev 5, curr 7, tick 1000
    assert_eq!(
        c.snapshot(),
        FreqSnapshot {
            tick_ms: 1000,
            curr: 7,
            prev: 5
        }
    );
}

#[test]
fn set_snapshot_restores_the_read_path() {
    let src = counter();
    src.add(0, 40);
    src.add(1000, 25);
    let snap = src.snapshot();

    let dst = counter();
    dst.set_snapshot(snap);
    assert_eq!(dst.snapshot(), snap);
    for t in [1000u64, 1500, 1999, 2000, 2500] {
        assert_eq!(dst.total_flap(t), src.total_flap(t), "t={t}");
        assert_eq!(dst.read_rate(t), src.read_rate(t), "t={t}");
    }
}

#[test]
fn snapshot_clamps_to_u32_on_the_wire() {
    let c = counter();
    c.add(0, u64::from(u32::MAX) + 10);
    assert_eq!(c.snapshot().curr, u32::MAX);
}
