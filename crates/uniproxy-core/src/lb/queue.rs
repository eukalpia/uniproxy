//! Requests that wait for a place on a server. Some may go to any server but those that they avoid,
//! others are meant for one (a cookie, a stick table, `use_server`). There is one line for all of them
//! and for all threads.
//!
//! A place that gets free is given to the first in line who can use it, in the moment in which it gets
//! free: it does not look free to anybody else, and there is no wake-up that could get lost. One who
//! leaves with a place gives it back like any other, to the next. So there is never a free place while
//! somebody waits who could have it, and who comes late may take what is free: it is of no use to
//! those in line.
//!
//! While nobody waits, all this costs a request a few plain loads. Whoever gets in line does so under
//! the lock, counts itself first and looks for a place after that; whoever frees a place, or changes a
//! server, does that first and looks for those who wait after that. One of the two sees the other.

use std::cell::OnceCell;
use std::collections::{HashMap, VecDeque};
use std::future::{Future, poll_fn};
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering, fence};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker, ready};
use std::time::Duration;

use uniproxy_rt::{self as rt, Sleep};

use super::lease::{Held, Lease};
use super::list::Seat;
use super::picker::Attempt;
use super::pool::Pool;
use super::server::{Server, monotonic_ms};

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

/// How many wait for the same: for any server, or for one. Written under the lock of the line.
#[derive(Default)]
pub(super) struct Length {
    now: AtomicUsize,
    /// The most there have been: `qmax` of `show stat`.
    most: AtomicUsize,
}

impl Length {
    pub(super) fn now(&self) -> usize {
        self.now.load(Ordering::SeqCst)
    }

    pub(super) fn most(&self) -> usize {
        self.most.load(Ordering::Relaxed)
    }

    /// `clear counters`: the longest line starts again from the line as it is.
    pub(super) fn clear_most(&self) {
        self.most.store(self.now(), Ordering::Relaxed);
    }
}

/// The line of a pool.
#[derive(Default)]
pub(super) struct Line {
    /// Those who may go to any server. (Those who wait for one are counted on that one.)
    pub(super) any: Length,
    /// All of them.
    all: AtomicUsize,
    /// When somebody last looked for what a slowstart has added.
    looked_ms: AtomicU64,
    waiters: Mutex<Waiters>,
}

impl Line {
    /// All who wait, for any server and for one.
    pub(super) fn len(&self) -> usize {
        self.all.load(Ordering::SeqCst)
    }

    fn lock(&self) -> MutexGuard<'_, Waiters> {
        self.waiters.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[derive(Default)]
struct Waiters {
    /// The number of the next one. Numbers go up, so the front of each queue has waited longest.
    next: u64,
    /// Those who avoid no server.
    plain: Queue,
    /// Those who avoid the same servers wait together, however many they are: a place is offered once to
    /// each such group. None is empty.
    picky: Vec<(Box<[u64]>, Queue)>,
    /// Those who wait for one server, by its [number](Server::number). None is empty.
    own: HashMap<u64, (Arc<Server>, Queue)>,
}

type Queue = VecDeque<Waiter>;

struct Waiter {
    number: u64,
    /// Whether it still waits for a server that is in this state.
    takes: Takes,
    ticket: Arc<Ticket>,
}

/// What the server that a request waits for has to be: [in service](Server::takes_its_own) for one that belongs there,
/// [usable](Server::usable) for one that the balancer has sent, and anything if it is forced (`option persist`).
pub(super) type Takes = fn(&Server) -> bool;

/// What has become of one who waits.
enum Fate {
    /// Nothing yet. It is still in line.
    Waits(Waker),
    Has(Arc<Server>, Held),
    /// There is no server for it any more.
    Nothing,
    /// It has been told.
    Told,
}

struct Ticket(Mutex<Fate>);

impl Ticket {
    fn lock(&self) -> MutexGuard<'_, Fate> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn take(&self) -> Fate {
        std::mem::replace(&mut *self.lock(), Fate::Told)
    }
}

/// Which queue one waits in.
#[derive(Clone, Copy)]
enum Of<'a> {
    Any { avoid: &'a [u64] },
    One(&'a Arc<Server>),
}

/// One who waits. It leaves when this is dropped; if it has been given a place by then, that is for the
/// next one.
pub(super) struct Waiting<'a> {
    pool: &'a Pool,
    number: u64,
    avoid: Box<[u64]>,
    /// `None`: any server will do.
    server: Option<Arc<Server>>,
    ticket: Arc<Ticket>,
}

impl Waiting<'_> {
    /// Its place, once it has one; `None`: there is no server for it any more.
    pub(super) async fn place(&self) -> Option<(Arc<Server>, Held)> {
        let mut nap: Option<Pin<Box<Sleep>>> = None;
        poll_fn(|cx| {
            loop {
                if let Poll::Ready(answer) = self.poll(cx) {
                    return Poll::Ready(answer);
                }
                // The others say when a place is free, but nobody says when a limit has risen by itself.
                let Some(step) = self.pool.warms_up() else {
                    if nap.take().is_some() {
                        self.pool.offer_more();
                        continue;
                    }
                    return Poll::Pending;
                };
                ready!(nap.get_or_insert_with(|| Box::pin(rt::sleep(step))).as_mut().poll(cx));
                nap = None;
                self.pool.offer_as_it_warms(step);
            }
        })
        .await
    }

    fn poll(&self, cx: &Context<'_>) -> Poll<Option<(Arc<Server>, Held)>> {
        let mut fate = self.ticket.lock();
        if let Fate::Waits(waker) = &mut *fate {
            waker.clone_from(cx.waker());
            return Poll::Pending;
        }
        match std::mem::replace(&mut *fate, Fate::Told) {
            Fate::Has(server, held) => Poll::Ready(Some((server, held))),
            _ => Poll::Ready(None),
        }
    }
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        if matches!(*self.ticket.lock(), Fate::Told) {
            return;
        }
        let of = match &self.server {
            Some(server) => Of::One(server),
            None => Of::Any { avoid: &self.avoid },
        };
        Turn::of(self.pool).leaves(of, self.number);
        if let Fate::Has(server, held) = self.ticket.take() {
            server.free(held);
        }
    }
}

/// What a request finds that wants a place.
pub(super) enum Joined<'a> {
    Has(Lease),
    /// There is no server for it.
    Nothing,
    /// It is in line; `None`: it is not, for it did not want to wait.
    Waits(Option<Waiting<'a>>),
}

/// Whether a request waits if there is no place.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Patience {
    None,
    Waits,
}

/// Wakes when dropped.
#[derive(Default)]
struct Wakes(Vec<Waker>);

impl Drop for Wakes {
    fn drop(&mut self) {
        self.0.drain(..).for_each(Waker::wake);
    }
}

/// The line, while it is locked. Nothing else is locked under it but the list of the servers and a
/// ticket.
struct Turn<'a> {
    // In this order: they are woken when the lock is gone.
    waiters: MutexGuard<'a, Waiters>,
    wakes: Wakes,
    pool: &'a Pool,
    /// The servers, for those who need to know.
    servers: OnceCell<Arc<[Arc<Server>]>>,
    /// The numbers of the servers that are usable and no backups.
    primaries: OnceCell<Vec<u64>>,
}

impl Pool {
    /// A place on `server` has become free. Whoever has waited longest and can use it gets it.
    pub(super) fn offer(&self, server: &Arc<Server>) {
        if server.own_queue.now() > 0 || self.line().any.now() > 0 {
            Turn::of(self).fill(server);
        }
    }

    /// The load has risen, and with it the limits of the servers that follow it.
    pub(super) fn offer_more(&self) {
        if self.line().len() > 0 {
            Turn::of(self).fill_all();
        }
    }

    /// The state of a server has changed, or its limit.
    pub(super) fn look_again(&self) {
        fence(Ordering::SeqCst);
        if self.line().len() > 0 {
            let mut turn = Turn::of(self);
            turn.send_away();
            turn.fill_all();
            if self.warms_up().is_some() {
                turn.rouse();
            }
        }
    }

    /// The limits of servers in their slowstart may have risen. All who wait look at this after `step`; the
    /// first of them does it for the others.
    fn offer_as_it_warms(&self, step: Duration) {
        let (now, last) = (monotonic_ms(), self.line().looked_ms.load(Ordering::Relaxed));
        let is_due = now.saturating_sub(last) >= step.as_millis() as u64 / 2;
        if is_due && self.line().looked_ms.compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed).is_ok() {
            self.offer_more();
        }
    }

    /// A place on any server but those that it avoids, by `attempt`, for one who has not found a free one
    /// or is not the first to look.
    pub(super) fn join_any(&self, avoid: &[u64], patience: Patience, mut attempt: impl FnMut() -> Attempt) -> Joined<'_> {
        let mut avoid = avoid.to_vec();
        avoid.sort_unstable();
        avoid.dedup();
        let mut turn = Turn::of(self);
        let of = Of::Any { avoid: &avoid };
        turn.count(of, 1);
        // Where somebody waits already who may go to the same servers there is nothing for this one.
        while !turn.waits_alike(&avoid) {
            match attempt() {
                Attempt::Got(lease) => match turn.first_for(lease.server()) {
                    None => return turn.has(of, lease),
                    // It has been free for a moment only: whoever has freed it is about to offer it.
                    Some(first) => {
                        let server = lease.server().clone();
                        lease.give_on().into_iter().for_each(|held| turn.give(first, &server, held));
                    }
                },
                Attempt::None => {
                    turn.count(of, -1);
                    return Joined::Nothing;
                }
                Attempt::Full => break,
            }
        }
        turn.join(of, Server::usable, patience)
    }

    /// A place on the server of `seat`, as long as that is one that this request `takes`.
    pub(super) fn join_one(&self, seat: &Seat, takes: Takes, patience: Patience) -> Joined<'_> {
        let server = seat.server();
        let mut turn = Turn::of(self);
        let of = Of::One(server);
        turn.count(of, 1);
        if seat.is_gone() || !takes(seat) {
            turn.count(of, -1);
            return Joined::Nothing;
        }
        turn.fill(server);
        if turn.first_for(server).is_none()
            && let Some(lease) = Lease::try_new(seat.clone())
        {
            return turn.has(of, lease);
        }
        // It counts itself already.
        if patience == Patience::Waits && server.maxqueue > 0 && server.own_queue.now() > server.maxqueue as usize {
            turn.count(of, -1);
            return Joined::Nothing;
        }
        turn.join(of, takes, patience)
    }
}

impl<'a> Turn<'a> {
    fn of(pool: &'a Pool) -> Turn<'a> {
        Turn { waiters: pool.line().lock(), wakes: Wakes::default(), pool, servers: OnceCell::new(), primaries: OnceCell::new() }
    }

    fn servers(&self) -> &Arc<[Arc<Server>]> {
        self.servers.get_or_init(|| self.pool.servers())
    }

    /// One more in line, or one less. The numbers are changed under the lock only, and those who do not
    /// have it look at them.
    fn count(&self, of: Of<'_>, by: isize) {
        let length = match of {
            Of::Any { .. } => &self.pool.line().any,
            Of::One(server) => &server.own_queue,
        };
        length.now.fetch_add(by as usize, Ordering::SeqCst);
        self.pool.line().all.fetch_add(by as usize, Ordering::SeqCst);
        fence(Ordering::SeqCst);
    }

    /// Whether somebody waits who avoids the same servers.
    fn waits_alike(&self, avoid: &[u64]) -> bool {
        match avoid {
            [] => !self.waiters.plain.is_empty(),
            _ => self.waiters.picky.iter().any(|(theirs, _)| **theirs == *avoid),
        }
    }

    /// Whether the state of `server` lets those have it who wait for any and avoid `avoid`: as
    /// `Picker::snapshot` sees it.
    fn may_use(&self, avoid: &[u64], server: &Server) -> bool {
        if !server.usable() || avoid.contains(&server.number()) {
            return false;
        }
        if !server.backup {
            return true;
        }
        let primaries = self.primaries.get_or_init(|| {
            self.servers().iter().filter(|s| !s.backup && s.usable()).map(|s| s.number()).collect()
        });
        let is_next = || self.servers().iter().find(|s| s.backup && s.usable()).is_some_and(|s| s.number() == server.number());
        primaries.iter().all(|n| avoid.contains(n)) && (self.pool.allbackups || is_next())
    }

    /// The first in line who can use a place on `server`: its number, and the queue at whose front it is.
    fn first_for(&self, server: &Arc<Server>) -> Option<First> {
        let first = |queue: &Queue| queue.front().map(|w| w.number);
        // The server may have gone down a moment ago, and those who wait for it be told next.
        let has_it = |w: &&Waiter| !server.is_gone() && (w.takes)(server);
        let own = self.waiters.own.get(&server.number()).and_then(|(_, queue)| queue.front()).filter(has_it);
        let mut found = own.map(|w| (w.number, First::Own(server.number())));
        let mut offer = |number: Option<u64>, who: First, avoid: &[u64]| {
            if let Some(number) = number
                && found.is_none_or(|(before, _)| number < before)
                && self.may_use(avoid, server)
            {
                found = Some((number, who));
            }
        };
        offer(first(&self.waiters.plain), First::Plain, &[]);
        for (at, (avoid, queue)) in self.waiters.picky.iter().enumerate() {
            offer(first(queue), First::Picky(at), avoid);
        }
        found.map(|(_, who)| who)
    }

    /// Gives a place on `server` to `first`, who leaves the line with it.
    fn give(&mut self, first: First, server: &Arc<Server>, held: Held) {
        let (length, waiter) = match first {
            First::Plain => (&self.pool.line().any, pop(&mut self.waiters.plain)),
            First::Picky(at) => {
                let waiter = self.waiters.picky.get_mut(at).and_then(|(_, queue)| queue.pop_front());
                if self.waiters.picky.get(at).is_some_and(|(_, queue)| queue.is_empty()) {
                    self.waiters.picky.swap_remove(at);
                }
                (&self.pool.line().any, waiter)
            }
            First::Own(number) => {
                let waiter = self.waiters.own.get_mut(&number).and_then(|(_, queue)| queue.pop_front());
                if self.waiters.own.get(&number).is_some_and(|(_, queue)| queue.is_empty()) {
                    self.waiters.own.remove(&number);
                }
                (&server.own_queue, waiter)
            }
        };
        let Some(waiter) = waiter else { return server.put_back(held) };
        length.now.fetch_sub(1, Ordering::SeqCst);
        self.pool.line().all.fetch_sub(1, Ordering::SeqCst);
        self.tell(&waiter.ticket, Fate::Has(server.clone(), held));
    }

    fn tell(&mut self, ticket: &Ticket, fate: Fate) {
        if let Fate::Waits(waker) = std::mem::replace(&mut *ticket.lock(), fate) {
            self.wakes.0.push(waker);
        }
    }

    /// Gives the free places of `server` to those who wait for them.
    fn fill(&mut self, server: &Arc<Server>) {
        while server.has_room()
            && let Some(first) = self.first_for(server)
            && let Some(held) = server.try_take()
        {
            self.give(first, server, held);
        }
    }

    /// [`Turn::fill`] for every server that somebody waits for.
    fn fill_all(&mut self) {
        if self.waiters.plain.is_empty() && self.waiters.picky.is_empty() {
            let wanted: Vec<Arc<Server>> = self.waiters.own.values().map(|(server, _)| server.clone()).collect();
            wanted.iter().for_each(|server| self.fill(server));
        } else {
            self.servers().clone().iter().for_each(|server| self.fill(server));
        }
    }

    /// Wakes all, to see that they have to [look](Pool::offer_as_it_warms) from now on.
    fn rouse(&mut self) {
        let waiters = &self.waiters;
        let any = waiters.plain.iter().chain(waiters.picky.iter().flat_map(|(_, queue)| queue));
        for waiter in any.chain(waiters.own.values().flat_map(|(_, queue)| queue)) {
            if let Fate::Waits(waker) = &*waiter.ticket.lock() {
                self.wakes.0.push(waker.clone());
            }
        }
    }

    /// Tells those for whom there is no server any more.
    fn send_away(&mut self) {
        let mut sent = Vec::new();
        self.waiters.own.retain(|_, (server, queue)| {
            let before = queue.len();
            if server.is_gone() {
                sent.extend(queue.drain(..).map(|w| w.ticket));
            } else {
                queue.iter().filter(|w| !(w.takes)(server)).for_each(|w| sent.push(w.ticket.clone()));
                queue.retain(|w| (w.takes)(server));
            }
            server.own_queue.now.fetch_sub(before - queue.len(), Ordering::SeqCst);
            !queue.is_empty()
        });
        let own = sent.len();
        let hopeless = |turn: &Turn<'_>, avoid: &[u64]| !turn.servers().iter().any(|s| turn.may_use(avoid, s));
        if !self.waiters.plain.is_empty() && hopeless(self, &[]) {
            sent.extend(std::mem::take(&mut self.waiters.plain).into_iter().map(|w| w.ticket));
        }
        for at in (0..self.waiters.picky.len()).rev() {
            if hopeless(self, &self.waiters.picky[at].0) {
                sent.extend(self.waiters.picky.swap_remove(at).1.into_iter().map(|w| w.ticket));
            }
        }
        self.pool.line().any.now.fetch_sub(sent.len() - own, Ordering::SeqCst);
        self.pool.line().all.fetch_sub(sent.len(), Ordering::SeqCst);
        for ticket in sent {
            self.tell(&ticket, Fate::Nothing);
        }
    }

    /// One who has been counted has found a place.
    fn has(mut self, of: Of<'_>, lease: Lease) -> Joined<'a> {
        self.count(of, -1);
        self.has_risen();
        Joined::Has(lease)
    }

    /// There is one request more. That is more load, and there may be servers whose limit follows it.
    fn has_risen(&mut self) {
        if self.pool.follows_load() {
            self.fill_all();
        }
    }

    /// The end of the line for one who has been counted and has found nothing.
    fn join(mut self, of: Of<'_>, takes: Takes, patience: Patience) -> Joined<'a> {
        if patience == Patience::None {
            self.count(of, -1);
            return Joined::Waits(None);
        }
        let number = self.waiters.next;
        self.waiters.next += 1;
        let ticket = Arc::new(Ticket(Mutex::new(Fate::Waits(Waker::noop().clone()))));
        let waiter = Waiter { number, takes, ticket: ticket.clone() };
        let (avoid, server) = match of {
            Of::Any { avoid: [] } => {
                self.waiters.plain.push_back(waiter);
                (Box::default(), None)
            }
            Of::Any { avoid } => {
                match self.waiters.picky.iter_mut().find(|(theirs, _)| **theirs == *avoid) {
                    Some((_, queue)) => queue.push_back(waiter),
                    None => self.waiters.picky.push((avoid.into(), VecDeque::from([waiter]))),
                }
                (avoid.into(), None)
            }
            Of::One(server) => {
                self.waiters.own.entry(server.number()).or_insert_with(|| (server.clone(), Queue::new())).1.push_back(waiter);
                (Box::default(), Some(server.clone()))
            }
        };
        let length = match of {
            Of::Any { .. } => &self.pool.line().any,
            Of::One(server) => &server.own_queue,
        };
        length.most.fetch_max(length.now(), Ordering::Relaxed);
        self.has_risen();
        Joined::Waits(Some(Waiting { pool: self.pool, number, avoid, server, ticket }))
    }

    /// The one with this `number` waits no longer, if it still does.
    fn leaves(&mut self, of: Of<'_>, number: u64) {
        fn remove(queue: &mut Queue, number: u64) -> bool {
            let at = queue.binary_search_by_key(&number, |w| w.number);
            at.is_ok_and(|at| queue.remove(at).is_some())
        }
        let was_there = match of {
            Of::Any { avoid: [] } => remove(&mut self.waiters.plain, number),
            Of::Any { avoid } => match self.waiters.picky.iter().position(|(theirs, _)| **theirs == *avoid) {
                None => false,
                Some(at) => {
                    let was_there = remove(&mut self.waiters.picky[at].1, number);
                    if self.waiters.picky[at].1.is_empty() {
                        self.waiters.picky.swap_remove(at);
                    }
                    was_there
                }
            },
            Of::One(server) => match self.waiters.own.get_mut(&server.number()) {
                None => false,
                Some((_, queue)) => {
                    let (was_there, empty) = (remove(queue, number), queue.is_empty());
                    if empty {
                        self.waiters.own.remove(&server.number());
                    }
                    was_there
                }
            },
        };
        if was_there {
            self.count(of, -1);
        }
    }
}

/// Where the first in line is found.
#[derive(Clone, Copy)]
enum First {
    Plain,
    /// The place of its group.
    Picky(usize),
    /// The number of its server.
    Own(u64),
}

/// The first of a queue that stays when it is empty. The memory of a long line does not stay with it.
fn pop(queue: &mut Queue) -> Option<Waiter> {
    const KEPT: usize = 1024;
    let first = queue.pop_front();
    if queue.is_empty() && queue.capacity() > KEPT {
        *queue = Queue::new();
    }
    first
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, SocketAddr};
    use std::sync::atomic::Ordering::Relaxed;

    use super::*;
    use crate::lb::{AdminState, Algo, Meant, ServerSpec};

    #[test]
    fn a_server_that_goes_down_has_no_place_for_those_who_want_it_in_service() {
        rt::block_on(async {
            for forced in [false, true] {
                let spec = ServerSpec { max_connections: Some(1), ..ServerSpec::new(SocketAddr::from(([10, 0, 0, 1], 80))) };
                let pool = Pool::with_limits(vec![spec], Algo::RoundRobin);
                let (picker, server) = (pool.picker(0), pool.servers()[0].clone());
                let held = picker.pick(None::<IpAddr>, &[]).unwrap();
                let seat = picker.find(Meant::Number(server.number()), &[], forced).unwrap();
                let mut waits = pin!(picker.wait_for(&seat, forced, Duration::from_secs(5)));
                assert!(poll_fn(|cx| Poll::Ready(waits.as_mut().poll(cx).is_pending())).await);
                // The place becomes free when the state has changed already, and nobody has been told.
                server.change(|| {
                    server.admin.store(AdminState::Maint as u8, Relaxed);
                    drop(held);
                });
                assert_eq!(waits.await.unwrap().is_some(), forced, "forced: {forced}");
                assert_eq!((server.active(), server.queued()), (0, 0));
            }
        });
    }
}
