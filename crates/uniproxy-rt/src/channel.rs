//! Multi-producer, single-consumer channel that wakes the receiver's thread.

use std::collections::VecDeque;
use std::future::poll_fn;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Poll, Waker};

struct State<T> {
    queue: VecDeque<T>,
    waker: Option<Waker>,
}

struct Chan<T> {
    state: Mutex<State<T>>,
    senders: AtomicUsize,
    /// The receiver has gone. It says so itself: to compare the number of references with that of the
    /// senders is wrong for the moment in which another thread takes a sender of its own.
    abandoned: AtomicBool,
}

/// Sending half; clone it for more producers.
pub struct Sender<T> {
    chan: Arc<Chan<T>>,
}

/// Receiving half; lives on one thread at a time.
pub struct Receiver<T> {
    chan: Arc<Chan<T>>,
}

/// Creates an unbounded channel.
pub fn channel<T: Send>() -> (Sender<T>, Receiver<T>) {
    let chan = Arc::new(Chan {
        state: Mutex::new(State { queue: VecDeque::new(), waker: None }),
        senders: AtomicUsize::new(1),
        abandoned: AtomicBool::new(false),
    });
    (Sender { chan: chan.clone() }, Receiver { chan })
}

impl<T> Sender<T> {
    /// Whether there is a receiver.
    pub fn is_wanted(&self) -> bool {
        !self.chan.abandoned.load(Ordering::Acquire)
    }

    /// Queues `v` and wakes the receiver. Never blocks; delivery is silently dropped if
    /// the receiver is gone.
    pub fn send(&self, v: T) {
        let waker = {
            let mut st = self.chan.state.lock().unwrap();
            // (It is set under the lock, so that nothing is queued behind the receiver's back.)
            if self.chan.abandoned.load(Ordering::Acquire) {
                return;
            }
            st.queue.push_back(v);
            st.waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }
}

impl<T> Clone for Sender<T> {
    fn clone(&self) -> Self {
        self.chan.senders.fetch_add(1, Ordering::AcqRel);
        Sender { chan: self.chan.clone() }
    }
}

impl<T> Drop for Sender<T> {
    fn drop(&mut self) {
        if self.chan.senders.fetch_sub(1, Ordering::AcqRel) == 1 {
            let w = self.chan.state.lock().unwrap().waker.take();
            if let Some(w) = w {
                w.wake();
            }
        }
    }
}

impl<T> Drop for Receiver<T> {
    /// What nobody will take goes too: there may be somebody who waits for an answer to it.
    fn drop(&mut self) {
        let left = {
            let mut st = self.chan.state.lock().unwrap_or_else(|p| p.into_inner());
            self.chan.abandoned.store(true, Ordering::Release);
            st.waker = None;
            std::mem::take(&mut st.queue)
        };
        // Outside of the lock: these may have senders of this channel.
        drop(left);
    }
}

impl<T> Receiver<T> {
    /// Next value, or `None` once every sender is dropped and the queue is empty.
    pub async fn recv(&self) -> Option<T> {
        poll_fn(|cx| {
            let mut st = self.chan.state.lock().unwrap();
            if let Some(v) = st.queue.pop_front() {
                return Poll::Ready(Some(v));
            }
            if self.chan.senders.load(Ordering::Acquire) == 0 {
                return Poll::Ready(None);
            }
            match &st.waker {
                Some(w) if w.will_wake(cx.waker()) => {}
                _ => st.waker = Some(cx.waker().clone()),
            }
            Poll::Pending
        })
        .await
    }
}
