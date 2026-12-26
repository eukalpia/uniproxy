//! How many connections to a server wait for a request, over all threads, and for how long one may
//! (HAProxy `pool-max-conn`, `pool-purge-delay`). They are counted only where their number has a limit.

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
use std::time::Duration;

/// What a server says itself; what it does not say is as its route has it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IdleSpec {
    /// How many. `Some(None)`: as many as there are.
    pub most: Option<Option<u32>>,
    pub age: Option<Duration>,
}

/// The connections to a server that wait.
#[derive(Debug, Default)]
pub struct Idle {
    pub spec: IdleSpec,
    now: Arc<AtomicU32>,
}

/// The place of one of them, free again when it is dropped.
#[derive(Debug)]
pub struct IdlePlace(Arc<AtomicU32>);

impl Drop for IdlePlace {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Relaxed);
    }
}

impl Idle {
    pub fn new(spec: IdleSpec) -> Idle {
        Idle { spec, now: Arc::default() }
    }

    /// A place among `most`. `None`: they are all taken.
    pub fn place(&self, most: u32) -> Option<IdlePlace> {
        self.now.try_update(Relaxed, Relaxed, |n| (n < most).then(|| n + 1)).ok()?;
        Some(IdlePlace(self.now.clone()))
    }

    /// Whether `place` is one of these.
    pub fn has(&self, place: &IdlePlace) -> bool {
        Arc::ptr_eq(&self.now, &place.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_place_is_free_again_when_its_connection_has_gone() {
        let (idle, other) = (Idle::default(), Idle::default());
        let (a, b) = (idle.place(2).unwrap(), idle.place(2).unwrap());
        assert!(idle.place(2).is_none() && idle.place(0).is_none());
        assert!(idle.has(&a) && !other.has(&a));
        drop(b);
        assert!(idle.place(2).is_some());
        assert!(idle.place(1).is_none(), "the first is there still");
    }
}
