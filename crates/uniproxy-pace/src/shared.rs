//! The clocks of a limit that streams with the same key share.

use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use crate::clock::Clock;

/// Stands for a key. Clients often choose the key (a header, a cookie), and could choose a long
/// one; two that collide cannot be found without the random states.
pub(crate) type Id = [u64; 2];

const SHARDS: usize = 16;

/// Every key of which there is a stream has a clock. When the last stream ends, the clock stays
/// as long as it is ahead: a client could get around the limit with many short requests
/// otherwise. That is not long, so there are hardly more clocks than streams.
#[derive(Debug)]
pub(crate) struct Shared {
    per: String,
    hashers: [RandomState; 2],
    shards: [Mutex<Shard>; SHARDS],
}

#[derive(Debug, Default)]
struct Shard {
    clocks: HashMap<Id, Arc<Clock>>,
    /// Clocks without a stream are looked for when there are so many.
    sweep_at: usize,
}

/// A small shard is not worth sweeping.
const FEW: usize = 64;

impl Shared {
    pub fn new(per: &str) -> Shared {
        Shared { per: per.to_owned(), hashers: Default::default(), shards: Default::default() }
    }

    pub fn per(&self) -> &str {
        &self.per
    }

    pub fn len(&self) -> usize {
        self.shards.iter().map(|s| lock(s).clocks.len()).sum()
    }

    fn shard(&self, id: Id) -> MutexGuard<'_, Shard> {
        lock(&self.shards[id[0] as usize % SHARDS])
    }

    /// The clock of `key`, for one more stream.
    pub fn enter(&self, key: &[u8], now: Instant) -> (Id, Arc<Clock>) {
        let id = [self.hashers[0].hash_one(key), self.hashers[1].hash_one(key)];
        let mut shard = self.shard(id);
        if let Some(clock) = shard.clocks.get(&id) {
            clock.join();
            return (id, clock.clone());
        }
        if shard.clocks.len() >= shard.sweep_at.max(FEW) {
            shard.clocks.retain(|_, c| c.streams() > 0 || c.is_ahead(now));
            shard.sweep_at = 2 * shard.clocks.len();
        }
        let clock = Arc::new(Clock::new(now));
        shard.clocks.insert(id, clock.clone());
        (id, clock)
    }

    /// One stream less.
    pub fn leave(&self, id: Id, clock: &Clock) {
        let mut shard = self.shard(id);
        if clock.part() == 0 && !clock.is_ahead(Instant::now()) {
            shard.clocks.remove(&id);
        }
    }
}

/// Nothing panics while a shard is locked, and a map is whole after any of its methods.
fn lock(shard: &Mutex<Shard>) -> MutexGuard<'_, Shard> {
    shard.lock().unwrap_or_else(PoisonError::into_inner)
}
