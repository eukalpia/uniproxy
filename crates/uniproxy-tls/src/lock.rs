//! A single-threaded, non-reentrant async lock: at most one holder writes ciphertext to the
//! socket at a time, so records reach the wire in the order rustls produced them.

use std::cell::{Cell, RefCell};
use std::future::poll_fn;
use std::task::{Poll, Waker};

#[derive(Default)]
pub(crate) struct TxLock {
    held: Cell<bool>,
    waiters: RefCell<Vec<Waker>>,
}

/// Releases the lock on drop, also when the holder's future is cancelled.
pub(crate) struct TxGuard<'a>(&'a TxLock);

impl TxLock {
    pub(crate) fn is_held(&self) -> bool {
        self.held.get()
    }

    /// Takes the lock if it is free; never waits.
    pub(crate) fn try_lock(&self) -> Option<TxGuard<'_>> {
        if self.held.get() {
            return None;
        }
        self.held.set(true);
        Some(TxGuard(self))
    }

    /// Waits until the lock is free, then takes it.
    pub(crate) async fn lock(&self) -> TxGuard<'_> {
        poll_fn(|cx| match self.try_lock() {
            Some(g) => Poll::Ready(g),
            None => {
                let mut ws = self.waiters.borrow_mut();
                // Re-polls of the same waiter must not pile up duplicates.
                if !ws.iter().any(|w| w.will_wake(cx.waker())) {
                    ws.push(cx.waker().clone());
                }
                Poll::Pending
            }
        })
        .await
    }
}

impl Drop for TxGuard<'_> {
    fn drop(&mut self) {
        self.0.held.set(false);
        let waiters = std::mem::take(&mut *self.0.waiters.borrow_mut());
        for w in waiters {
            w.wake();
        }
    }
}
