//! Requests that wait for a place. Those that any server may take wait in the queue of the pool;
//! those meant for one server (a cookie, a stick table, `use_server`) wait in the server's own.
//! A place that gets free goes to whoever has waited longest in either.

use std::collections::VecDeque;
use std::future::{Future, poll_fn};
use std::pin::pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering, fence};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::task::Waker;

use super::pool::Pool;

/// Runs `pick`. If it has to wait, `ahead` becomes the number of those that wait already: the
/// length of the `line`, in which it is by then, without it.
pub async fn in_line<T>(pick: impl Future<Output = T>, line: impl Fn() -> usize, ahead: &mut usize) -> T {
    let mut pick = pin!(pick);
    let mut waits = false;
    poll_fn(|cx| {
        let picked = pick.as_mut().poll(cx);
        if picked.is_pending() && !std::mem::replace(&mut waits, true) {
            *ahead = line().saturating_sub(1);
        }
        picked
    })
    .await
}

/// One queue, shared by all threads, in the order of the numbers of those who wait. While it is
/// empty it costs the end of a request one atomic load.
#[derive(Default)]
pub(super) struct WaitQueue {
    len: AtomicUsize,
    /// The longest the line has been: `qmax` of `show stat`. Raised only on the waiting path.
    most: AtomicUsize,
    waiters: Mutex<VecDeque<(u64, Waker)>>,
}

impl WaitQueue {
    fn lock(&self) -> MutexGuard<'_, VecDeque<(u64, Waker)>> {
        self.waiters.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn len(&self) -> usize {
        self.len.load(Ordering::SeqCst)
    }

    pub(super) fn most(&self) -> usize {
        self.most.load(Ordering::Relaxed)
    }

    /// `clear counters`: the longest line starts again from the line as it is.
    pub(super) fn clear_most(&self) {
        self.most.store(self.len(), Ordering::Relaxed);
    }

    /// Puts `number` in line, or back in line: one who was woken for nothing keeps the place it
    /// had. Look for a free place after this call, not before it: whoever frees one from now on
    /// sees that somebody waits.
    fn register(&self, number: u64, waker: &Waker) {
        let mut q = self.lock();
        match q.binary_search_by_key(&number, |(n, _)| *n) {
            Ok(at) => q[at].1.clone_from(waker),
            Err(at) => {
                q.insert(at, (number, waker.clone()));
                self.most.fetch_max(q.len(), Ordering::Relaxed);
            }
        }
        self.len.store(q.len(), Ordering::SeqCst);
        fence(Ordering::SeqCst);
    }

    /// Whether `number` was still in line.
    fn remove(&self, number: u64) -> bool {
        let mut q = self.lock();
        let at = q.binary_search_by_key(&number, |(n, _)| *n);
        if let Ok(at) = at {
            q.remove(at);
            self.len.store(q.len(), Ordering::SeqCst);
        }
        at.is_ok()
    }

    /// The number of the one who has waited longest.
    fn oldest(&self) -> Option<u64> {
        if self.len() == 0 {
            return None;
        }
        self.lock().front().map(|(n, _)| *n)
    }

    /// `false`: nobody waits.
    fn wake_one(&self) -> bool {
        let first = {
            let mut q = self.lock();
            let first = q.pop_front();
            self.len.store(q.len(), Ordering::SeqCst);
            first
        };
        first.map(|(_, w)| w.wake()).is_some()
    }

    pub(super) fn wake_all(&self) {
        fence(Ordering::SeqCst);
        if self.len() == 0 {
            return;
        }
        let all = {
            let mut q = self.lock();
            self.len.store(0, Ordering::SeqCst);
            std::mem::take(&mut *q)
        };
        for (_, w) in all {
            w.wake();
        }
    }
}

/// Wakes the one who has waited longest in either queue.
pub(super) fn wake_oldest(own: &WaitQueue, shared: &WaitQueue) {
    loop {
        let queue = match (own.oldest(), shared.oldest()) {
            (None, None) => return,
            (Some(o), Some(s)) if s < o => shared,
            (Some(_), _) => own,
            (None, Some(_)) => shared,
        };
        // Another thread may have woken the last one of this queue since; there is still the other.
        if queue.wake_one() {
            return;
        }
    }
}

/// Numbers for those who wait, one series for all queues of a pool.
#[derive(Default)]
pub(super) struct Numbers(AtomicU64);

impl Numbers {
    fn next(&self) -> u64 {
        self.0.fetch_add(1, Ordering::Relaxed)
    }
}

/// One who waits in `queue`. It leaves when this is dropped, with a place or without. If it had
/// been woken by then, the place that it was woken for may be free, and somebody else is woken.
pub(super) struct Waiting<'a> {
    pool: &'a Pool,
    queue: &'a WaitQueue,
    number: u64,
}

impl<'a> Waiting<'a> {
    pub(super) fn new(pool: &'a Pool, queue: &'a WaitQueue) -> Waiting<'a> {
        Waiting { pool, queue, number: pool.numbers.next() }
    }

    pub(super) fn register(&self, waker: &Waker) {
        self.queue.register(self.number, waker);
    }
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        if !self.queue.remove(self.number) {
            self.pool.servers().iter().filter(|s| s.has_room()).for_each(|s| s.wake_next());
        }
    }
}
