//! A lock for what every request reads and almost nothing writes.
//!
//! The readers of an ordinary `RwLock` all count themselves in one place, and with many threads
//! the cache line of that counter moves between the cores for every request. Here each thread
//! has a place of its own, so that readers do not touch what other readers touch. A writer has
//! to take all the places, which is slower, and rare.

use std::cell::UnsafeCell;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{PoisonError, RwLock, RwLockWriteGuard};

/// More threads than this share places, which is slower but as correct.
const LANES: usize = 64;

/// One place, on cache lines of its own (some processors fetch lines in pairs).
#[derive(Default)]
#[repr(align(128))]
struct Lane(RwLock<()>);

pub struct ManyReaders<T> {
    lanes: Box<[Lane]>,
    value: UnsafeCell<T>,
}

// SAFETY: as for `RwLock<T>`: the value is handed out as `&T` to several threads at a time
// (`T: Sync`), and as `&mut T` to any one of them (`T: Send`).
unsafe impl<T: Send + Sync> Sync for ManyReaders<T> {}

/// The place of this thread.
fn lane() -> usize {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    thread_local! {
        static LANE: usize = NEXT.fetch_add(1, Ordering::Relaxed) % LANES;
    }
    LANE.with(|l| *l)
}

impl<T: std::fmt::Debug> std::fmt::Debug for ManyReaders<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.read(|v| f.debug_tuple("ManyReaders").field(v).finish())
    }
}

impl<T> ManyReaders<T> {
    pub fn new(value: T) -> ManyReaders<T> {
        ManyReaders { lanes: (0..LANES).map(|_| Lane::default()).collect(), value: UnsafeCell::new(value) }
    }

    /// `f` must not use the same lock again: with a writer waiting, that never ends.
    pub fn read<R>(&self, f: impl FnOnce(&T) -> R) -> R {
        let _held = self.lanes[lane()].0.read().unwrap_or_else(PoisonError::into_inner);
        // SAFETY: `write` makes a `&mut T` only while it holds every lane for writing, and this
        // lane is held for reading until `f` has returned. The reference cannot leave `f`,
        // whose result does not depend on its lifetime.
        f(unsafe { &*self.value.get() })
    }

    pub fn write<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        // Always in the same order, so that two writers cannot wait for each other.
        let _held: Vec<RwLockWriteGuard<'_, ()>> =
            self.lanes.iter().map(|l| l.0.write().unwrap_or_else(PoisonError::into_inner)).collect();
        // SAFETY: with all lanes held for writing there is no reader and no other writer, and
        // the reference cannot leave `f`.
        f(unsafe { &mut *self.value.get() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Readers never see a half-made change, and no change is lost.
    #[test]
    fn writers_exclude_everybody() {
        let pair = ManyReaders::new((0u64, 0u64));
        let rounds = if cfg!(miri) { 50 } else { 20_000 };
        std::thread::scope(|s| {
            for _ in 0..2 {
                s.spawn(|| {
                    for _ in 0..rounds {
                        pair.write(|p| {
                            p.0 += 1;
                            p.1 += 1;
                        });
                    }
                });
            }
            for _ in 0..4 {
                s.spawn(|| {
                    let mut last = 0;
                    while last < 2 * rounds {
                        let (a, b) = pair.read(|p| *p);
                        assert_eq!(a, b);
                        assert!(a >= last);
                        last = a;
                    }
                });
            }
        });
        assert_eq!(pair.read(|p| p.0), 2 * rounds);
    }
}
