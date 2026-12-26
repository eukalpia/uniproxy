//! The connections whose request has not come yet. Anybody may open one and say nothing, and that must
//! not keep others from an answer: a new connection always gets a place here, and when all are
//! taken, one that waits gives up its own. An honest client sends its request at once, so it is never the
//! one that has waited longest.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap};
use std::future::{Future, poll_fn};
use std::net::IpAddr;
use std::pin::pin;
use std::rc::Rc;
use std::task::{Poll, Waker};

/// Connections that may wait at once. All jobs of a large company may begin at the same second.
pub(crate) const MAX_WAITING: usize = 256;

/// Who has opened a connection: an address, a /64 of IPv6 (one machine may have all of it), or a program of
/// this machine through a unix socket.
type From = Option<IpAddr>;

#[derive(Clone)]
pub(crate) struct Waiting(Rc<Room>);

struct Room {
    most: usize,
    inside: RefCell<Inside>,
}

#[derive(Default)]
struct Inside {
    next: u64,
    /// In the order in which they came.
    all: BTreeMap<u64, Rc<Waiter>>,
    /// How many of them each address has.
    of: HashMap<From, usize>,
}

struct Waiter {
    from: From,
    must_go: Cell<bool>,
    waker: Cell<Option<Waker>>,
}

impl Waiting {
    pub(crate) fn new(most: usize) -> Waiting {
        Waiting(Rc::new(Room { most, inside: RefCell::default() }))
    }

    /// A place for a connection from `from`, and whether another one had to go for it.
    pub(crate) fn enter(&self, from: From) -> (Place, bool) {
        let from = from.map(network);
        let mut inside = self.0.inside.borrow_mut();
        let is_full = inside.all.len() >= self.0.most;
        if is_full {
            inside.send_one_away();
        }
        let number = inside.next;
        inside.next += 1;
        let waiter = Rc::new(Waiter { from, must_go: Cell::new(false), waker: Cell::new(None) });
        inside.all.insert(number, waiter.clone());
        *inside.of.entry(from).or_default() += 1;
        (Place { room: self.0.clone(), number, waiter }, is_full)
    }
}

impl Inside {
    /// The one that has waited longest, of the address that has the most: whoever opens many
    /// connections takes the places of its own, and not those of others.
    fn send_one_away(&mut self) {
        let mut found: Option<(u64, usize)> = None;
        for (&number, waiter) in &self.all {
            let has = self.of.get(&waiter.from).copied().unwrap_or_default();
            if found.is_none_or(|(_, most)| has > most) {
                found = Some((number, has));
            }
        }
        if let Some(waiter) = found.and_then(|(number, _)| self.leave(number)) {
            waiter.must_go.set(true);
            waiter.waker.take().into_iter().for_each(Waker::wake);
        }
    }

    fn leave(&mut self, number: u64) -> Option<Rc<Waiter>> {
        let waiter = self.all.remove(&number)?;
        if let Some(has) = self.of.get_mut(&waiter.from) {
            *has -= 1;
            if *has == 0 {
                self.of.remove(&waiter.from);
            }
        }
        Some(waiter)
    }
}

fn network(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6((u128::from(v6) >> 64 << 64).into()),
        v4 => v4,
    }
}

/// A place among those that wait, until it is dropped.
pub(crate) struct Place {
    room: Rc<Room>,
    number: u64,
    waiter: Rc<Waiter>,
}

impl Place {
    /// What `work` gives; `None` if the place was needed for another one before that.
    pub(crate) async fn hold<F: Future>(&self, work: F) -> Option<F::Output> {
        let mut work = pin!(work);
        poll_fn(|cx| {
            if self.waiter.must_go.get() {
                return Poll::Ready(None);
            }
            self.waiter.waker.set(Some(cx.waker().clone()));
            work.as_mut().poll(cx).map(Some)
        })
        .await
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.room.inside.borrow_mut().leave(self.number);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(n: u8) -> From {
        Some(IpAddr::from([10, 0, 0, n]))
    }

    fn gone(places: &[Place]) -> Vec<usize> {
        places.iter().enumerate().filter(|(_, p)| p.waiter.must_go.get()).map(|(n, _)| n).collect()
    }

    #[test]
    fn a_full_room_sends_away_the_one_that_has_waited_longest() {
        let waiting = Waiting::new(3);
        let mut places: Vec<Place> = (0..3).map(|_| waiting.enter(ip(1)).0).collect();
        assert!(gone(&places).is_empty());
        for n in 1..=4 {
            let (place, is_full) = waiting.enter(ip(1));
            places.push(place);
            assert!(is_full);
            assert_eq!(gone(&places), (0..n).collect::<Vec<_>>());
        }
        drop(places);
        let inside = waiting.0.inside.borrow();
        assert!(inside.all.is_empty() && inside.of.is_empty());
    }

    #[test]
    fn who_opens_many_does_not_take_the_place_of_another_address() {
        let waiting = Waiting::new(8);
        let first = waiting.enter(ip(1)).0;
        let local = waiting.enter(None).0;
        let flood: Vec<Place> = (0..100).map(|_| waiting.enter(ip(2)).0).collect();
        // A network of IPv6 counts as one, whatever address of it is used.
        let of_net = |n: u16| Some(IpAddr::from([0x2001, 0xdb8, 0, 1, 0, 0, 0, n]));
        let net: Vec<Place> = (0..100).map(|n| waiting.enter(of_net(n)).0).collect();
        assert!(!first.waiter.must_go.get() && !local.waiter.must_go.get());
        assert!(gone(&flood).len() > 90 && gone(&net).len() > 90);
    }

    #[test]
    fn a_place_that_is_given_back_is_free_again() {
        let waiting = Waiting::new(2);
        let kept = waiting.enter(ip(1)).0;
        // One client after the other, as often as it likes.
        for _ in 0..1000 {
            assert!(!waiting.enter(ip(1)).1);
        }
        assert!(!kept.waiter.must_go.get());
    }
}
