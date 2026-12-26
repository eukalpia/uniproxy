//! Timers: a min-heap of deadlines with lazy removal of cancelled entries.
//!
//! HAProxy keeps timers in an ebtree (O(log n) insert, O(1) delete). A binary heap with
//! tombstones gives the same asymptotics for our access pattern; a timer wheel comes
//! later if profiles ask for it.

use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use crate::exec::{Who, try_with, with};

/// The number of a slot, and how many timers that slot has had before.
type TimerId = (u32, u32);

#[derive(Default)]
pub(crate) struct Timers {
    heap: BinaryHeap<Reverse<(Instant, TimerId)>>,
    slots: Vec<(u32, Option<Who>)>,
    free: Vec<u32>,
}

impl Timers {
    fn insert(&mut self, deadline: Instant, who: Who) -> TimerId {
        let i = self.free.pop().unwrap_or_else(|| {
            self.slots.push((0, None));
            (self.slots.len() - 1) as u32
        });
        let slot = &mut self.slots[i as usize];
        slot.1 = Some(who);
        let id = (i, slot.0);
        self.heap.push(Reverse((deadline, id)));
        id
    }

    /// Who waits for the timer; `None` if it has fired or has been removed.
    fn waits(&mut self, (i, turn): TimerId) -> Option<&mut Who> {
        self.slots.get_mut(i as usize).filter(|s| s.0 == turn)?.1.as_mut()
    }

    /// Ends the timer; returns who waited for it.
    fn end(&mut self, (i, turn): TimerId) -> Option<Who> {
        let slot = self.slots.get_mut(i as usize).filter(|s| s.0 == turn)?;
        let who = slot.1.take()?;
        slot.0 = slot.0.wrapping_add(1);
        self.free.push(i);
        Some(who)
    }

    fn remove(&mut self, id: TimerId) {
        self.end(id);
        // Keep the heap from growing without bound under heavy cancellation.
        let live = self.slots.len() - self.free.len();
        if self.heap.len() > 64 && self.heap.len() > 4 * live {
            let slots = &self.slots;
            self.heap.retain(|Reverse((_, (i, turn)))| slots[*i as usize].0 == *turn);
        }
    }

    /// Earliest live deadline.
    pub(crate) fn next_deadline(&mut self) -> Option<Instant> {
        while let Some(&Reverse((deadline, id))) = self.heap.peek() {
            if self.waits(id).is_some() {
                return Some(deadline);
            }
            self.heap.pop();
        }
        None
    }

    /// Removes every timer due at `now`, and returns who has waited for them, earliest first.
    pub(crate) fn expire(&mut self, now: Instant) -> Vec<Who> {
        let mut out = Vec::new();
        while let Some(&Reverse((deadline, id))) = self.heap.peek()
            && deadline <= now
        {
            self.heap.pop();
            out.extend(self.end(id));
        }
        out
    }
}

/// Future returned by [`sleep`] and [`sleep_until`].
pub struct Sleep {
    deadline: Instant,
    id: Option<TimerId>,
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
        with(|rt| {
            let mut timers = rt.timers.borrow_mut();
            match self.id {
                Some(id) => match timers.waits(id) {
                    Some(who) => who.renew(rt, cx.waker()),
                    None => {
                        self.id = None;
                        return Poll::Ready(());
                    }
                },
                // The loop's clock may be a little late, never early.
                None if self.deadline <= rt.now.get() => return Poll::Ready(()),
                None => self.id = Some(timers.insert(self.deadline, rt.who(cx.waker()))),
            }
            Poll::Pending
        })
    }
}

impl Drop for Sleep {
    fn drop(&mut self) {
        if let Some(id) = self.id.take() {
            try_with(|rt| rt.timers.borrow_mut().remove(id));
        }
    }
}

/// Lets the other tasks and the I/O of this thread have their turn.
pub async fn yield_now() {
    let mut yielded = false;
    std::future::poll_fn(|cx| {
        if std::mem::replace(&mut yielded, true) {
            return Poll::Ready(());
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    })
    .await
}

/// Waits until the loop has looked for events once more and the tasks that these have woken have had
/// their turn: whoever sends what others write can put more of it into one packet. The loop does not
/// sleep meanwhile, so that nothing is held back when nothing else is to be done.
pub async fn after_events() {
    let mut waited = false;
    std::future::poll_fn(|cx| {
        if std::mem::replace(&mut waited, true) {
            return Poll::Ready(());
        }
        with(|rt| rt.after_events.borrow_mut().push(cx.waker().clone()));
        Poll::Pending
    })
    .await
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
    /// A limit that is so long may count from the turn of the event loop, which is known.
    const LONG: Duration = Duration::from_secs(1);
    let mut f = std::pin::pin!(f);
    let from = if d >= LONG { with(|rt| rt.now.get()) } else { Instant::now() };
    let mut s = std::pin::pin!(sleep_until(from + d));
    std::future::poll_fn(|cx| {
        if let Poll::Ready(v) = f.as_mut().poll(cx) {
            return Poll::Ready(Ok(v));
        }
        s.as_mut().poll(cx).map(|()| Err(Elapsed))
    })
    .await
}

/// Limits for one who waits again and again. [`timeout`] sets a timer and removes it, each time; this one
/// lets it stand and looks, when it fires, whether it is time already. So a task may be woken for nothing,
/// once in the time that its waits may take.
#[derive(Default)]
pub struct Timer(Option<Sleep>);

impl Timer {
    /// Like [`timeout`]. The time counts from this turn of the event loop.
    pub async fn timeout<F: Future>(&mut self, d: Duration, f: F) -> Result<F::Output, Elapsed> {
        let mut f = std::pin::pin!(f);
        let due = with(|rt| rt.now.get()) + d;
        std::future::poll_fn(|cx| {
            if let Poll::Ready(v) = f.as_mut().poll(cx) {
                return Poll::Ready(Ok(v));
            }
            // One that would fire too late is of no use; one that fires too early is set again then.
            let timer = match &mut self.0 {
                Some(timer) if timer.deadline <= due => timer,
                other => other.insert(sleep_until(due)),
            };
            while Pin::new(&mut *timer).poll(cx).is_ready() {
                if timer.deadline == due {
                    return Poll::Ready(Err(Elapsed));
                }
                *timer = sleep_until(due);
            }
            Poll::Pending
        })
        .await
    }
}
