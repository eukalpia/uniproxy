//! Bandwidth limits: how fast one stream, or all streams with the same key, may pass bytes on
//! (HAProxy `filter bwlim-in` and `bwlim-out`).
//!
//! A limit is a clock that the bytes move ahead: by as long as they should take. A piece may go
//! when the clock's time has come, so the pieces come evenly, without a burst at the start and a
//! long silence after it. Streams that share a limit share its clock, and get their turns in the
//! order in which they ask. Whoever needs little leaves the rest to the others.
//!
//! Nothing here waits: [`Turns::book`] says when a piece may go, and the caller sleeps.
#![forbid(unsafe_code)]
#![deny(clippy::print_stdout, clippy::print_stderr)]

mod clock;
mod shared;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use clock::Clock;
use shared::{Id, Shared};

/// Which way bytes go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Way {
    /// To the server.
    Up,
    /// To the client.
    Down,
}

/// So many bytes in so much time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rate {
    bytes: u64,
    period: Duration,
}

impl Rate {
    /// `None` if one of them is zero.
    pub fn new(bytes: u64, period: Duration) -> Option<Rate> {
        (bytes > 0 && !period.is_zero()).then_some(Rate { bytes, period })
    }

    /// The same with another number of bytes or another period, where they are given and not zero.
    pub fn or(self, bytes: Option<u64>, period: Option<Duration>) -> Rate {
        Rate { bytes: bytes.filter(|&n| n > 0).unwrap_or(self.bytes), period: period.filter(|p| !p.is_zero()).unwrap_or(self.period) }
    }

    /// How long `n` bytes should take, in nanoseconds.
    fn cost(self, n: usize) -> u64 {
        let ns = (n as u128).saturating_mul(self.period.as_nanos()) / u128::from(self.bytes);
        u64::try_from(ns).unwrap_or(u64::MAX)
    }

    /// How many bytes go in `time`.
    fn bytes_in(self, time: Duration) -> u64 {
        let bytes = u128::from(self.bytes).saturating_mul(time.as_nanos()) / self.period.as_nanos();
        u64::try_from(bytes).unwrap_or(u64::MAX)
    }
}

/// The most keys that a shared limit keeps clocks for. A key that a client can choose would
/// otherwise make the table grow with every request.
pub const MAX_KEYS: usize = 65_536;

/// A piece is about what passes in this time: more would come in jerks, less would cost more
/// wake-ups than the bytes are worth.
const PIECE: Duration = Duration::from_millis(20);

/// A limit of the configuration.
#[derive(Debug)]
pub struct Limit {
    name: String,
    way: Way,
    rate: Rate,
    /// The fewest bytes that go at a time, unless there are no more.
    min_size: usize,
    shared: Option<Shared>,
}

impl Limit {
    /// A limit for each stream by itself.
    pub fn each(name: &str, way: Way, rate: Rate, min_size: usize) -> Limit {
        Limit { name: name.to_owned(), way, rate, min_size: min_size.max(1), shared: None }
    }

    /// A limit that all streams with the same key have together. `per` is the expression that
    /// gives the key.
    pub fn together(name: &str, way: Way, rate: Rate, min_size: usize, per: &str) -> Limit {
        Limit { shared: Some(Shared::new(per)), ..Limit::each(name, way, rate, min_size) }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn way(&self) -> Way {
        self.way
    }

    pub fn rate(&self) -> Rate {
        self.rate
    }

    /// The expression for the key, if streams share the limit.
    pub fn per(&self) -> Option<&str> {
        self.shared.as_ref().map(Shared::per)
    }

    /// How many keys are being kept.
    pub fn keys(&self) -> usize {
        self.shared.as_ref().map_or(0, Shared::len)
    }

    /// Puts a stream under the limit, at a rate of its own where the limit is for each stream.
    /// `key` matters only where it is shared.
    pub fn begin(self: &Arc<Self>, rate: Rate, key: &[u8], now: Instant) -> Turns {
        match &self.shared {
            None => Turns { limit: self.clone(), rate, clock: Arc::new(Clock::new(now)), id: None },
            Some(shared) => {
                let (id, clock) = shared.enter(key, now);
                Turns { limit: self.clone(), rate: self.rate, clock, id }
            }
        }
    }
}

/// One stream under a [`Limit`].
#[derive(Debug)]
pub struct Turns {
    limit: Arc<Limit>,
    rate: Rate,
    clock: Arc<Clock>,
    /// Where the clock is kept, when it is shared.
    id: Option<Id>,
}

impl Turns {
    pub fn limit(&self) -> &Arc<Limit> {
        &self.limit
    }

    /// The most bytes to pass on at a time. The more streams share the limit, the fewer, so that
    /// each gets its turn soon.
    pub fn piece(&self) -> usize {
        let fair = self.rate.bytes_in(PIECE) / u64::from(self.clock.streams().max(1));
        // One that lets less through in a period than the smallest piece passes that much.
        let least = (self.limit.min_size as u64).min(self.rate.bytes);
        usize::try_from(fair.max(least)).unwrap_or(usize::MAX)
    }

    /// Books `n` bytes and says when they may go. Whoever does not send them after all has to
    /// [give them back](Self::give_back).
    pub fn book(&self, n: usize, now: Instant) -> Instant {
        self.clock.book(self.rate.cost(n), now)
    }

    /// Returns `n` bytes that were booked and have not been sent.
    pub fn give_back(&self, n: usize) {
        self.clock.give_back(self.rate.cost(n));
    }
}

impl Drop for Turns {
    fn drop(&mut self) {
        if let (Some(shared), Some(id)) = (&self.limit.shared, self.id) {
            shared.leave(id, &self.clock);
        }
    }
}

/// The limits of the configuration, by name.
#[derive(Debug, Default)]
pub struct Limits(HashMap<String, Arc<Limit>>);

impl Limits {
    pub fn get(&self, name: &str) -> Option<&Arc<Limit>> {
        self.0.get(name)
    }

    pub fn iter(&self) -> impl Iterator<Item = &Arc<Limit>> {
        self.0.values()
    }
}

impl FromIterator<Limit> for Limits {
    fn from_iter<I: IntoIterator<Item = Limit>>(limits: I) -> Limits {
        Limits(limits.into_iter().map(|l| (l.name.clone(), Arc::new(l))).collect())
    }
}
