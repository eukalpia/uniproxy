//! Which thread serves a new connection. The kernel deals them out by a hash of their addresses, and that
//! leaves one thread with half as many again as another: the clients of the busier one wait for longer.
//! So a thread that accepts compares itself with another one, chosen by chance, and gives the connection
//! to that one if it has clearly less to do (HAProxy: `tune.listener.multi-queue`).

use std::cell::Cell;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, Ordering::Relaxed};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};

use uniproxy_addr::Addr;
use uniproxy_io::Sock;

use crate::overload::{self, MAX_THREADS};

/// How new connections are spread over the threads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Spread {
    /// To the one of two threads that has less to do.
    #[default]
    Load,
    /// To one thread after the other.
    Even,
    /// As the kernel deals them out.
    Off,
}

static SPREAD: AtomicU8 = AtomicU8::new(0);

/// For all listeners of the process.
pub fn spread(how: Spread) {
    SPREAD.store(how as u8, Relaxed);
}

/// A line of the cache for each: a thread that counts its own must not disturb the others.
#[repr(align(128))]
struct Count(AtomicU32);

/// Per thread: the connections of clients that it has, or is about to get.
static SERVED: [Count; MAX_THREADS] = [const { Count(AtomicU32::new(0)) }; MAX_THREADS];

thread_local! {
    static HERE: Cell<Option<usize>> = const { Cell::new(None) };
}

/// This thread is the one with that index from now on.
pub(crate) fn begin(index: usize) {
    HERE.set(Some(index).filter(|i| *i < MAX_THREADS));
}

/// How many connections of clients this thread has.
pub fn served_here() -> u32 {
    HERE.get().map_or(0, |i| SERVED[i].0.load(Relaxed))
}

/// Counts one connection for a thread, until this is dropped.
#[derive(Debug)]
pub(crate) struct Place(usize);

impl Place {
    pub fn on(index: usize) -> Option<Place> {
        SERVED.get(index)?.0.fetch_add(1, Relaxed);
        Some(Place(index))
    }

    pub fn here() -> Option<Place> {
        Place::on(HERE.get()?)
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        SERVED[self.0].0.fetch_sub(1, Relaxed);
    }
}

/// What a thread has to do.
#[derive(Debug, Clone, Copy)]
struct Load {
    conns: u32,
    /// Percent of the last half second.
    busy: u8,
    /// Its clients wait for it already.
    late: bool,
}

impl Load {
    /// `None`: nobody counts for this thread.
    fn of(index: usize) -> Option<Load> {
        let conns = SERVED.get(index)?.0.load(Relaxed);
        Some(Load { conns, busy: 100 - overload::idle_of(index), late: overload::is_late(index) })
    }

    /// Whether a thread with this load gives a new connection to one with `other`. Waking another thread
    /// costs something: a small difference is not worth it.
    fn gives_to(self, other: Load) -> bool {
        let hotter = other.busy >= 95 && other.busy > self.busy.saturating_add(10);
        if other.late || hotter {
            return false;
        }
        // (Few connections may be much work.)
        self.conns >= other.conns + 2 + other.conns / 32 || (self.busy >= 95 && other.busy <= 60)
    }
}

/// An accepted connection on its way to another thread.
pub(crate) struct Given {
    pub sock: Sock,
    pub peer: Addr,
    pub place: Option<Place>,
}

/// Connections that a thread has been given and has not taken yet, at most.
const MOST_GIVEN: usize = 32;

/// What the accept loop of one thread is given by the others.
#[derive(Default)]
struct Hatch {
    /// The loop runs. (Changed under the lock.)
    open: AtomicBool,
    given: Mutex<(VecDeque<Given>, Option<Waker>)>,
}

impl Hatch {
    fn lock(&self) -> MutexGuard<'_, (VecDeque<Given>, Option<Waker>)> {
        self.given.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The accept loops of one listener, of which each may give to the others.
pub(crate) struct Hatches(Vec<Hatch>);

impl Hatches {
    pub fn new(threads: usize) -> Hatches {
        Hatches((0..threads).map(|_| Hatch::default()).collect())
    }

    pub fn open(&self, index: usize) {
        self.0[index].open.store(true, Relaxed);
    }

    /// Gives the connection to thread `to`. Back if its loop does not take any.
    fn give(&self, to: usize, sock: Sock, peer: Addr) -> Result<(), (Sock, Addr)> {
        let hatch = &self.0[to];
        let waker = {
            let mut given = hatch.lock();
            if !hatch.open.load(Relaxed) || given.0.len() >= MOST_GIVEN {
                return Err((sock, peer));
            }
            given.0.push_back(Given { sock, peer, place: Place::on(to) });
            given.1.take()
        };
        waker.iter().for_each(Waker::wake_by_ref);
        Ok(())
    }

    /// What thread `index` has been given.
    pub fn poll(&self, index: usize, cx: &mut Context<'_>) -> Poll<Given> {
        let mut given = self.0[index].lock();
        if let Some(next) = given.0.pop_front() {
            return Poll::Ready(next);
        }
        if !given.1.as_ref().is_some_and(|w| w.will_wake(cx.waker())) {
            given.1 = Some(cx.waker().clone());
        }
        Poll::Pending
    }

    /// Thread `index` takes no more. The next one of those that it has been given already, which must all be
    /// served.
    pub fn close(&self, index: usize) -> Option<Given> {
        let mut given = self.0[index].lock();
        self.0[index].open.store(false, Relaxed);
        given.0.pop_front()
    }
}

/// Of one accept loop: who is asked next.
pub(crate) struct Chooser {
    index: usize,
    last: Cell<u32>,
}

impl Chooser {
    pub fn new(index: usize) -> Chooser {
        Chooser { index, last: Cell::new((index as u32 + 1).wrapping_mul(0x9E37_79B9)) }
    }

    /// Gives a connection that this thread has accepted to another one, if that is better. `Some`: it stays.
    pub fn keep(&self, hatches: &Hatches, sock: Sock, peer: Addr) -> Option<(Sock, Addr)> {
        let threads = hatches.0.len().min(MAX_THREADS);
        let to = match SPREAD.load(Relaxed) {
            _ if threads < 2 => return Some((sock, peer)),
            0 => {
                let other = (self.index + 1 + self.random() as usize % (threads - 1)) % threads;
                if !Load::of(self.index).zip(Load::of(other)).is_some_and(|(own, other)| own.gives_to(other)) {
                    return Some((sock, peer));
                }
                other
            }
            1 => {
                self.last.set(self.last.get().wrapping_add(1));
                self.last.get() as usize % threads
            }
            _ => return Some((sock, peer)),
        };
        if to == self.index { Some((sock, peer)) } else { hatches.give(to, sock, peer).err() }
    }

    /// xorshift32
    fn random(&self) -> u32 {
        let mut x = self.last.get();
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        self.last.set(x);
        x
    }
}

/// The thread with the fewest connections among some that come after `from`, for a listener on one thread
/// that deals them out.
pub(crate) fn next_of(threads: usize, from: usize) -> usize {
    const LOOK: usize = 8;
    let next = (from + 1) % threads;
    if SPREAD.load(Relaxed) != 0 {
        return next;
    }
    let after = (0..threads.min(LOOK)).map(|i| (next + i) % threads);
    after.min_by_key(|i| SERVED.get(*i).map_or(0, |c| c.0.load(Relaxed))).unwrap_or(next)
}

#[cfg(test)]
mod tests {
    use super::*;

    const REST: Load = Load { conns: 0, busy: 0, late: false };

    #[test]
    fn a_thread_gives_to_one_that_has_clearly_less() {
        let of = |conns| Load { conns, ..REST };
        assert!(of(2).gives_to(of(0)) && !of(1).gives_to(of(0)));
        assert!(!of(100).gives_to(of(96)) && of(101).gives_to(of(96)));
        assert!(!of(5).gives_to(of(500)));
    }

    #[test]
    fn a_thread_that_is_late_or_much_hotter_gets_nothing() {
        let busy = Load { conns: 50, busy: 70, late: false };
        assert!(!busy.gives_to(Load { late: true, ..REST }));
        assert!(!busy.gives_to(Load { busy: 100, ..REST }));
        assert!(Load { busy: 100, ..busy }.gives_to(Load { busy: 100, ..REST }), "where all are busy the number counts");
    }

    #[test]
    fn a_thread_that_is_full_with_little_gives_to_one_that_rests() {
        let full = Load { conns: 1, busy: 100, late: false };
        assert!(full.gives_to(Load { conns: 40, busy: 10, late: false }));
        assert!(!full.gives_to(Load { conns: 40, busy: 80, late: false }));
    }

    /// Of the threads beyond [`MAX_THREADS`] nothing is known: they keep what they accept.
    #[test]
    fn a_thread_that_nobody_counts_keeps_its_connections() {
        let threads = MAX_THREADS + 2;
        let hatches = Hatches::new(threads);
        (0..threads).for_each(|i| hatches.open(i));
        let sock = || uniproxy_io::sock::tcp_for(&([127, 0, 0, 1], 0).into()).unwrap();
        let peer = Addr::from(std::net::SocketAddr::from(([127, 0, 0, 1], 9)));
        for index in [MAX_THREADS, threads - 1] {
            assert!(Chooser::new(index).keep(&hatches, sock(), peer).is_some());
            assert!(!overload::is_late(index) && overload::idle_of(index) == 100);
        }
    }
}
