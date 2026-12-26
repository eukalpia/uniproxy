//! `limits.streams_elasticity` (HAProxy `tune.streams-elasticity`): the more clients there are, the
//! fewer requests at once each new connection is told it may have, so that all of them together stay
//! within what the process is meant for.

use std::sync::atomic::{AtomicU64, Ordering};

use crate::service::Worker;

/// What open connections were given beyond one request each.
static EXTRA: AtomicU64 = AtomicU64::new(0);

/// The streams of one connection, until it ends.
pub(super) struct Share {
    pub streams: u32,
}

impl Share {
    /// `None`: nothing is limited, and every connection has `most`.
    pub fn of(w: &Worker, most: u32) -> Option<Share> {
        let percent = w.svc.opts.streams_elasticity;
        if percent == 0 {
            return None;
        }
        let global = w.svc.global();
        let streams = streams(percent, most, global.max_connections(), global.open(), EXTRA.load(Ordering::Relaxed));
        EXTRA.fetch_add(u64::from(streams - 1), Ordering::Relaxed);
        Some(Share { streams })
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        EXTRA.fetch_sub(u64::from(self.streams - 1), Ordering::Relaxed);
    }
}

/// How many of `most` a new connection gets, itself among the `open` ones: the larger of an equal part
/// of what is left and of a part of `most` that shrinks as it is given away, as HAProxy counts it.
fn streams(percent: u32, most: u32, max_connections: u32, open: usize, given: u64) -> u32 {
    let all = u64::from(max_connections) * u64::from(percent.saturating_sub(100)) / 100;
    let to_come = u64::from(max_connections).saturating_sub((open as u64).saturating_sub(1));
    if most <= 1 || to_come == 0 || given >= all {
        return 1;
    }
    let left = all - given;
    let shrunk = u128::from(left) * u128::from(most - 1) / u128::from(all);
    let extra = left.div_ceil(to_come).max(shrunk as u64);
    // The equal part may be more than was asked for: nobody gets more than the usual limit.
    1 + extra.min(u64::from(most - 1)) as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_few_clients_have_all_their_streams_and_many_share() {
        // 1000 connections, 10 streams for each on average.
        assert_eq!(streams(1000, 100, 1000, 1, 0), 100);
        assert_eq!(streams(100, 100, 1000, 1, 0), 1, "one stream for each and none beyond");
        let (mut given, mut shares) = (0, Vec::new());
        for open in 1..=1000 {
            let n = streams(1000, 100, 1000, open, given);
            given += u64::from(n - 1);
            shares.push(n);
        }
        assert!(shares.windows(2).all(|w| w[0] >= w[1]), "nobody gets more than who came before");
        assert!(shares.iter().all(|n| (1..=100).contains(n)));
        assert!((8000..=9000 + 100).contains(&given), "{given} of 9000");
        assert_eq!(streams(1000, 100, 1000, 1001, given), 1);
        assert_eq!(streams(u32::MAX, u32::MAX, u32::MAX, usize::MAX, u64::MAX), 1);
    }
}
