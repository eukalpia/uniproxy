//! The sessions that no server has ever answered, as the threads of a listener know them of each other. All threads share
//! the places, and those who forge addresses may fill them from one thread. So a thread that has fewer of
//! them gives its new client the place of one that another thread has, and asks that thread to end it.
//!
//! This is looked at when a session begins, ends or is answered for the first time, and not for a datagram.

use std::future::poll_fn;
use std::sync::atomic::{AtomicU32, Ordering::Relaxed, Ordering::SeqCst};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::task::{Poll, Waker};

pub(super) struct Strangers(Vec<OfThread>);

#[derive(Default)]
#[repr(align(128))]
struct OfThread {
    /// How many it has. Nobody else writes it.
    has: AtomicU32,
    /// How many of them are to end: their places are taken already.
    wanted: AtomicU32,
    waits: Mutex<Option<Waker>>,
}

impl OfThread {
    fn left(&self) -> u32 {
        self.has.load(Relaxed).saturating_sub(self.wanted.load(Relaxed))
    }

    fn waits(&self) -> MutexGuard<'_, Option<Waker>> {
        self.waits.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Strangers {
    pub fn new(threads: usize) -> Strangers {
        Strangers((0..threads.max(1)).map(|_| OfThread::default()).collect())
    }

    /// `thread` has `n` now.
    pub fn are(&self, thread: usize, n: u32) {
        self.0[thread].has.store(n, Relaxed);
    }

    fn others(&self, thread: usize) -> impl Iterator<Item = &OfThread> {
        self.0.iter().enumerate().filter(move |(i, _)| *i != thread).map(|(_, t)| t)
    }

    /// Whether another thread than this one has some.
    pub fn elsewhere(&self, thread: usize) -> bool {
        self.others(thread).any(|t| t.left() > 0)
    }

    /// Has another thread end one, if it has more than twice as many as this one. (With about as many on both it is
    /// cheaper to end one here.) False: there is no such thread, or so many as `most_wanted` are to end already.
    ///
    /// It is told first, and only then its place is taken: so there are never more places than the limit and what is
    /// [`wanted`](Self::wanted), whoever looks.
    pub fn end_one_elsewhere(&self, thread: usize, most_wanted: usize) -> bool {
        if self.wanted() >= most_wanted {
            return false;
        }
        let Some(most) = self.others(thread).max_by_key(|t| t.left()) else { return false };
        if most.left() <= self.0[thread].left().saturating_mul(2) {
            return false;
        }
        match most.wanted.try_update(SeqCst, SeqCst, |n| (n < most.has.load(Relaxed)).then_some(n + 1)) {
            Ok(0) => {
                let waker = most.waits().take();
                waker.into_iter().for_each(Waker::wake);
                true
            }
            // (It knows already that there is something to do.)
            Ok(_) => true,
            Err(_) => false,
        }
    }

    /// How many `thread` is to end.
    pub fn wanted_of(&self, thread: usize) -> u32 {
        self.0[thread].wanted.load(SeqCst)
    }

    /// How many are to end on all threads.
    pub fn wanted(&self) -> usize {
        self.0.iter().map(|t| t.wanted.load(SeqCst) as usize).sum()
    }

    /// Waits until some of `thread` are to end, and says how many.
    pub async fn are_wanted(&self, thread: usize) -> u32 {
        let this = &self.0[thread];
        poll_fn(|cx| {
            // First the waker and then the look: who comes from now on finds it.
            *this.waits() = Some(cx.waker().clone());
            match this.wanted.load(SeqCst) {
                0 => Poll::Pending,
                n => Poll::Ready(n),
            }
        })
        .await
    }

    /// `n` of those that `thread` was asked for are done with.
    pub fn have_ended(&self, thread: usize, n: u32) {
        self.0[thread].wanted.fetch_sub(n, SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_thread_with_the_most_is_asked_and_never_for_more_than_it_has() {
        let all = Strangers::new(3);
        assert!(!all.elsewhere(0) && !all.end_one_elsewhere(0, 100));
        all.are(1, 2);
        all.are(2, 5);
        assert!(all.elsewhere(0) && all.elsewhere(1));
        let wanted = |all: &Strangers| [0, 1, 2].map(|i| all.0[i].wanted.load(Relaxed));
        assert!((0..7).all(|_| all.end_one_elsewhere(0, 100)));
        assert_eq!((wanted(&all), all.wanted()), ([0, 2, 5], 7));
        assert!(!all.elsewhere(0) && !all.end_one_elsewhere(0, 100));
        assert_eq!((all.wanted_of(1), all.wanted_of(2)), (2, 5));
        all.have_ended(2, 5);
        all.are(2, 0);
        assert_eq!(all.wanted(), 2);
    }

    #[test]
    fn a_thread_that_has_about_as_many_ends_its_own() {
        let all = Strangers::new(2);
        all.are(0, 4);
        all.are(1, 8);
        assert!(!all.end_one_elsewhere(0, 100));
        all.are(1, 9);
        assert!(all.end_one_elsewhere(0, 100));
        assert!(!all.end_one_elsewhere(0, 100), "that one is counted");
    }

    #[test]
    fn no_more_are_told_at_a_time_than_may_be() {
        let all = Strangers::new(2);
        all.are(1, 50);
        assert_eq!((0..10).filter(|_| all.end_one_elsewhere(0, 3)).count(), 3);
        all.have_ended(1, 1);
        assert!(all.end_one_elsewhere(0, 3) && !all.end_one_elsewhere(0, 3));
    }
}
