//! Fixed log-scale latency histograms: mergeable, O(1) to record, quantiles from buckets.
//!
//! Bucket `i < FINITE_BUCKETS` holds durations up to `500 us * 2^i`, that is
//! 0.5 ms, 1 ms, 2 ms ... 65.536 s. The last bucket (`+Inf`) holds the rest.
//! Bounds are inclusive upper bounds, as Prometheus `le` buckets are.

use std::time::Duration;

/// Upper bound of bucket 0, in microseconds.
const FIRST_BOUND_US: u64 = 500;

/// Buckets with a finite upper bound.
const FINITE_BUCKETS: usize = 18;

/// All buckets, including the `+Inf` overflow bucket.
pub const BUCKETS: usize = FINITE_BUCKETS + 1;

/// Slots one histogram occupies in a thread block: the buckets plus the sum in us.
pub(crate) const SLOTS: usize = BUCKETS + 1;

/// Index of the sum slot relative to the histogram base.
pub(crate) const SUM_SLOT: usize = BUCKETS;

/// Inclusive upper bound of bucket `i`, or `None` for the `+Inf` bucket.
///
/// ```
/// use std::time::Duration;
/// assert_eq!(uniproxy_stats::bucket_upper_bound(0), Some(Duration::from_micros(500)));
/// assert_eq!(uniproxy_stats::bucket_upper_bound(17), Some(Duration::from_micros(65_536_000)));
/// assert_eq!(uniproxy_stats::bucket_upper_bound(18), None);
/// ```
pub fn bucket_upper_bound(i: usize) -> Option<Duration> {
    (i < FINITE_BUCKETS).then(|| Duration::from_micros(FIRST_BOUND_US << i))
}

/// Bucket index for a duration of `us` microseconds, in O(1).
///
/// `q = ceil(us / 500)`; bucket `k` is the smallest with `2^k >= q`, that is
/// `k = ceil(log2 q)`, and `q <= 1` maps to bucket 0.
pub(crate) fn bucket_index(us: u64) -> usize {
    let q = us.div_ceil(FIRST_BOUND_US);
    if q <= 1 {
        return 0;
    }
    let k = 64 - (q - 1).leading_zeros() as usize;
    k.min(BUCKETS - 1)
}

/// Saturating conversion of a duration to whole microseconds.
pub(crate) fn duration_us(d: Duration) -> u64 {
    u64::try_from(d.as_micros()).unwrap_or(u64::MAX)
}

/// A latency histogram value: per-bucket counts and the sum of observations.
///
/// The count is the sum of the buckets, so `_count` and the `+Inf` bucket always
/// agree.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Histogram {
    buckets: [u64; BUCKETS],
    sum_us: u64,
}

impl Histogram {
    /// An empty histogram.
    pub fn new() -> Self {
        Self::default()
    }

    /// Records one observation.
    pub fn record(&mut self, d: Duration) {
        let us = duration_us(d);
        self.buckets[bucket_index(us)] += 1;
        self.sum_us = self.sum_us.wrapping_add(us);
    }

    /// Adds another histogram's buckets and sum into this one.
    pub fn merge(&mut self, other: &Histogram) {
        for (a, b) in self.buckets.iter_mut().zip(other.buckets.iter()) {
            *a = a.wrapping_add(*b);
        }
        self.sum_us = self.sum_us.wrapping_add(other.sum_us);
    }

    /// Per-bucket (non-cumulative) counts, in bucket order.
    pub fn buckets(&self) -> &[u64; BUCKETS] {
        &self.buckets
    }

    /// Total number of observations.
    pub fn count(&self) -> u64 {
        self.buckets.iter().fold(0u64, |a, b| a.wrapping_add(*b))
    }

    /// Sum of all observations, in microseconds.
    pub fn sum_us(&self) -> u64 {
        self.sum_us
    }

    /// Arithmetic mean, or `None` when empty.
    pub fn mean(&self) -> Option<Duration> {
        let n = self.count();
        (n > 0).then(|| Duration::from_micros(self.sum_us / n))
    }

    /// Estimated `q`-quantile (`q` in `[0, 1]`), or `None` when empty.
    ///
    /// Finds the bucket holding the rank `ceil(q * count)` and interpolates
    /// linearly inside it. The estimate is exact only when the samples inside the
    /// bucket are evenly spread, so the error is at most one bucket width (at most
    /// a factor of two). Samples in the `+Inf` bucket are reported as its lower
    /// bound, 65.536 s, which is a lower bound on the truth.
    pub fn quantile(&self, q: f64) -> Option<Duration> {
        let n = self.count();
        if n == 0 {
            return None;
        }
        let q = if q.is_nan() { 1.0 } else { q.clamp(0.0, 1.0) };
        let rank = ((q * n as f64).ceil() as u64).clamp(1, n);
        let mut before = 0u64;
        for (i, &c) in self.buckets.iter().enumerate() {
            if c == 0 {
                continue;
            }
            if before + c >= rank {
                let lo = if i == 0 { 0 } else { FIRST_BOUND_US << (i - 1) };
                let Some(hi_d) = bucket_upper_bound(i) else {
                    return Some(Duration::from_micros(lo));
                };
                let hi = u64::try_from(hi_d.as_micros()).unwrap_or(u64::MAX);
                let pos = (rank - before) as f64 / c as f64;
                let us = lo as f64 + (hi - lo) as f64 * pos;
                return Some(Duration::from_micros(us.round() as u64));
            }
            before += c;
        }
        None
    }

    /// Builds a histogram from raw slot values (crate-internal, used by the snapshot).
    pub(crate) fn from_slots(read: impl Fn(usize) -> u64) -> Self {
        let mut h = Self::default();
        for (i, b) in h.buckets.iter_mut().enumerate() {
            *b = read(i);
        }
        h.sum_us = read(SUM_SLOT);
        h
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_boundaries_are_inclusive_and_log_scale() {
        let cases = [
            (0, 0),
            (1, 0),
            (500, 0),
            (501, 1),
            (1_000, 1),
            (1_001, 2),
            (2_000, 2),
            (2_001, 3),
            (65_536_000, 17),
            (65_536_001, 18),
            (u64::MAX, 18),
        ];
        for (us, want) in cases {
            assert_eq!(bucket_index(us), want, "us={us}");
        }
        // Every finite bound lands in its own bucket, and bound+1 in the next.
        for i in 0..FINITE_BUCKETS {
            let b = u64::try_from(bucket_upper_bound(i).unwrap().as_micros()).unwrap();
            assert_eq!(bucket_index(b), i);
            assert_eq!(bucket_index(b + 1), i + 1);
        }
        assert_eq!(bucket_upper_bound(FINITE_BUCKETS), None);
        assert_eq!(BUCKETS, 19);
    }

    #[test]
    fn quantiles_on_uniform_bucket_data() {
        // 100 samples at exactly 1.5 ms all fall in (1 ms, 2 ms].
        let mut h = Histogram::new();
        for _ in 0..100 {
            h.record(Duration::from_micros(1_500));
        }
        assert_eq!(h.count(), 100);
        assert_eq!(h.quantile(0.5), Some(Duration::from_micros(1_500)));
        // rank 99 -> 1000 + 1000 * 0.99 = 1990 us.
        assert_eq!(h.quantile(0.99), Some(Duration::from_micros(1_990)));
        assert_eq!(h.mean(), Some(Duration::from_micros(1_500)));
    }

    #[test]
    fn quantiles_across_two_buckets() {
        // 90 samples at 0.4 ms (bucket 0), 10 at 30 ms (bucket 6: (16 ms, 32 ms]).
        let mut h = Histogram::new();
        for _ in 0..90 {
            h.record(Duration::from_micros(400));
        }
        for _ in 0..10 {
            h.record(Duration::from_millis(30));
        }
        // p90 is the last sample of bucket 0: its upper bound.
        assert_eq!(h.quantile(0.9), Some(Duration::from_micros(500)));
        // p95: rank 95 is 5 of 10 into bucket 6 -> 16 ms + 8 ms.
        assert_eq!(h.quantile(0.95), Some(Duration::from_millis(24)));
        assert_eq!(h.quantile(1.0), Some(Duration::from_millis(32)));
    }

    #[test]
    fn empty_and_overflow() {
        let mut h = Histogram::new();
        assert_eq!(h.quantile(0.5), None);
        assert_eq!(h.mean(), None);
        h.record(Duration::from_secs(600));
        assert_eq!(h.buckets()[BUCKETS - 1], 1);
        assert_eq!(h.quantile(0.5), Some(Duration::from_micros(65_536_000)));
        assert_eq!(
            h.quantile(f64::NAN),
            Some(Duration::from_micros(65_536_000))
        );
    }

    #[test]
    fn merge_adds_counts_and_sums() {
        let mut a = Histogram::new();
        let mut b = Histogram::new();
        a.record(Duration::from_millis(1));
        b.record(Duration::from_millis(3));
        b.record(Duration::from_millis(3));
        a.merge(&b);
        assert_eq!(a.count(), 3);
        assert_eq!(a.sum_us(), 7_000);
        assert_eq!(a.buckets()[1], 1);
        assert_eq!(a.buckets()[3], 2);
    }
}
