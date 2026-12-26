//! What all connections together may keep of what they send until their clients have acknowledged it (HAProxy
//! `tune.quic.mem.tx-max`). A connection has a part that follows its congestion window. When little is left, the parts get
//! smaller, but never so small that a connection stands still, so the sum may be somewhat above the limit.

use std::cell::Cell;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

/// Every connection may keep so much, whatever the others have: three datagrams.
pub(crate) const LEAST: u64 = 4096;

/// The memory that the connections of all threads share.
#[derive(Debug)]
pub(crate) struct Pool {
    most: u64,
    given: AtomicU64,
}

impl Pool {
    pub fn new(most: u64) -> Pool {
        Pool { most, given: AtomicU64::new(0) }
    }
}

/// What one connection has of it.
#[derive(Debug)]
pub(crate) struct Part {
    pool: Arc<Pool>,
    bytes: Cell<u64>,
}

impl Part {
    pub fn of(pool: &Arc<Pool>) -> Part {
        Part { pool: pool.clone(), bytes: Cell::new(0) }
    }

    /// The part from now on, when the connection has use for `wanted`: no more than half of what the others leave, so
    /// that there is something for the next one, too.
    pub fn ask(&self, wanted: u64) -> u64 {
        let had = self.bytes.get();
        let others = self.pool.given.load(Relaxed).saturating_sub(had);
        let has = wanted.min(self.pool.most.saturating_sub(others) / 2).max(LEAST);
        if has > had {
            self.pool.given.fetch_add(has - had, Relaxed);
        } else if has < had {
            self.pool.given.fetch_sub(had - has, Relaxed);
        }
        self.bytes.set(has);
        has
    }
}

impl Drop for Part {
    fn drop(&mut self) {
        self.pool.given.fetch_sub(self.bytes.get(), Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn many_connections_share_what_there_is_and_none_stands_still() {
        const MOST: u64 = 1 << 20;
        let pool = Arc::new(Pool::new(MOST));
        let parts: Vec<Part> = (0..500).map(|_| Part::of(&pool)).collect();
        for _ in 0..3 {
            let given: u64 = parts.iter().map(|part| part.ask(1 << 20)).sum();
            assert_eq!(given, pool.given.load(Relaxed));
            assert!(given <= MOST + 500 * LEAST, "{given}");
            assert!(parts.iter().all(|part| part.bytes.get() >= LEAST));
        }
        drop(parts);
        assert_eq!(pool.given.load(Relaxed), 0, "who goes gives it back");
    }

    #[test]
    fn who_wants_little_gets_it_and_leaves_the_rest() {
        let pool = Arc::new(Pool::new(1 << 20));
        let (one, other) = (Part::of(&pool), Part::of(&pool));
        assert_eq!(one.ask(20_000), 20_000);
        assert_eq!(other.ask(1 << 20), ((1 << 20) - 20_000) / 2);
        assert_eq!(other.ask(30_000), 30_000);
        assert_eq!(pool.given.load(Relaxed), 50_000);
    }
}
