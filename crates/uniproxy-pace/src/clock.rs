//! The clock of a limit.

use std::sync::LazyLock;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// How far behind a clock may stay: this much of a delay (a timer that fires late, a slow
/// sender) is caught up on, and no more.
const LAG: Duration = Duration::from_millis(50);

/// What the clocks count from.
static START: LazyLock<Instant> = LazyLock::new(Instant::now);

fn nanos(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
}

fn since_start(now: Instant) -> u64 {
    nanos(now.saturating_duration_since(*START))
}

/// The time until which everything that was booked takes.
#[derive(Debug)]
pub(crate) struct Clock {
    /// Nanoseconds since [`START`]. Nothing else is published with it, so `Relaxed` is enough.
    busy: AtomicU64,
    /// How many streams use it. Changed under the lock of its shard.
    streams: AtomicU32,
}

impl Clock {
    /// For one stream.
    pub fn new(now: Instant) -> Clock {
        Clock { busy: AtomicU64::new(since_start(now)), streams: AtomicU32::new(1) }
    }

    pub fn streams(&self) -> u32 {
        self.streams.load(Ordering::Relaxed)
    }

    pub fn join(&self) {
        self.streams.fetch_add(1, Ordering::Relaxed);
    }

    /// Returns how many streams are left.
    pub fn part(&self) -> u32 {
        self.streams.fetch_sub(1, Ordering::Relaxed) - 1
    }

    /// Moves the clock ahead by `cost` nanoseconds, and says from when on.
    pub fn book(&self, cost: u64, now: Instant) -> Instant {
        let earliest = since_start(now).saturating_sub(nanos(LAG));
        let mut busy = self.busy.load(Ordering::Relaxed);
        loop {
            let begin = busy.max(earliest);
            match self.busy.compare_exchange_weak(busy, begin.saturating_add(cost), Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => return START.checked_add(Duration::from_nanos(begin)).unwrap_or(now),
                Err(other) => busy = other,
            }
        }
    }

    pub fn give_back(&self, cost: u64) {
        let mut busy = self.busy.load(Ordering::Relaxed);
        while let Err(other) = self.busy.compare_exchange_weak(busy, busy.saturating_sub(cost), Ordering::Relaxed, Ordering::Relaxed) {
            busy = other;
        }
    }

    /// Whether something is booked for later. One that is not ahead tells nothing that a new one
    /// would not.
    pub fn is_ahead(&self, now: Instant) -> bool {
        self.busy.load(Ordering::Relaxed) > since_start(now)
    }
}
