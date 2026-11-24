//! Timers: a min-heap of deadlines with lazy removal of cancelled entries.
//!
//! HAProxy keeps timers in an ebtree (O(log n) insert, O(1) delete). A binary heap with
//! tombstones gives the same asymptotics for our access pattern; a timer wheel comes
//! later if profiles ask for it.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use crate::exec::{try_with, with};

#[derive(Default)]
pub(crate) struct Timers {
    heap: BinaryHeap<Reverse<(Instant, u64)>>,
    live: HashMap<u64, Waker>,
    next_id: u64,
}

impl Timers {
    fn insert(&mut self, deadline: Instant, waker: Waker) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        self.heap.push(Reverse((deadline, id)));
        self.live.insert(id, waker);
        id
    }

    fn update_waker(&mut self, id: u64, waker: &Waker) {
        if let Some(w) = self.live.get_mut(&id)
            && !w.will_wake(waker)
        {
            *w = waker.clone();
        }
    }

    fn remove(&mut self, id: u64) {
        self.live.remove(&id);
        // Keep the heap from growing without bound under heavy cancellation.
        if self.heap.len() > 64 && self.heap.len() > 4 * self.live.len() {
            let live = &self.live;
            self.heap.retain(|Reverse((_, id))| live.contains_key(id));
        }
    }

    /// Earliest live deadline.
    pub(crate) fn next_deadline(&mut self) -> Option<Instant> {
        while let Some(Reverse((d, id))) = self.heap.peek() {
            if self.live.contains_key(id) {
                return Some(*d);
            }
            self.heap.pop();
        }
        None
    }

    /// Removes and returns the wakers of every timer due at `now`, earliest first.
    pub(crate) fn expire(&mut self, now: Instant) -> Vec<Waker> {
        let mut out = Vec::new();
        while let Some(Reverse((d, id))) = self.heap.peek() {
            if *d > now {
                break;
            }
            let id = *id;
            self.heap.pop();
            if let Some(w) = self.live.remove(&id) {
                out.push(w);
            }
        }
        out
    }
}

/// Future returned by [`sleep`] and [`sleep_until`].
pub struct Sleep {
    deadline: Instant,
    id: Option<u64>,
}

/// Completes after `d`.
pub fn sleep(d: Duration) -> Sleep {
    sleep_until(Instant::now() + d)
}

/// Completes at `deadline`.
pub fn sleep_until(deadline: Instant) -> Sleep {
    Sleep { deadline, id: None }
}

impl Future for Sleep {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if Instant::now() >= self.deadline {
            if let Some(id) = self.id.take() {
                with(|rt| rt.timers.borrow_mut().remove(id));
            }
            return Poll::Ready(());
        }
        let deadline = self.deadline;
        match self.id {
            Some(id) => with(|rt| rt.timers.borrow_mut().update_waker(id, cx.waker())),
            None => {
                let id = with(|rt| rt.timers.borrow_mut().insert(deadline, cx.waker().clone()));
                self.id = Some(id);
            }
        }
        Poll::Pending
    }
}

impl Drop for Sleep {
    fn drop(&mut self) {
        if let Some(id) = self.id.take() {
            try_with(|rt| rt.timers.borrow_mut().remove(id));
        }
    }
}

/// Error of [`timeout`]: the deadline passed first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Elapsed;

impl fmt::Display for Elapsed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("deadline elapsed")
    }
}

impl std::error::Error for Elapsed {}

/// Runs `f`, giving up after `d`. `f` is dropped (cancelling its I/O) on timeout.
pub async fn timeout<F: Future>(d: Duration, f: F) -> Result<F::Output, Elapsed> {
    let mut f = std::pin::pin!(f);
    let mut s = std::pin::pin!(sleep(d));
    std::future::poll_fn(|cx| {
        if let Poll::Ready(v) = f.as_mut().poll(cx) {
            return Poll::Ready(Ok(v));
        }
        s.as_mut().poll(cx).map(|()| Err(Elapsed))
    })
    .await
}
