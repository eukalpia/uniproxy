//! HAProxy `strict-maxconn`: a server never has more connections than `max_connections`, those that
//! rest between two requests included. As a rule that number is the limit of requests alone, and
//! each thread may have resting connections besides.
//!
//! Who needs a connection when all are taken waits here, and a resting one is closed for it,
//! whichever thread has it. There is one, or will be soon: whoever waits here has the server's leave
//! for a request, of which there are no more than connections.

use std::collections::VecDeque;
use std::future::poll_fn;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Poll, Waker};

/// The connections of one server, for all threads.
pub(crate) struct Rooms(Mutex<Taken>);

#[derive(Default)]
struct Taken {
    /// 0: any number.
    most: usize,
    open: usize,
    /// Of these, how many are being closed for somebody who waits.
    closing: usize,
    /// In the order in which they came.
    waiting: VecDeque<(u64, Waker)>,
    next: u64,
}

impl Taken {
    fn free(&self) -> usize {
        if self.most == 0 { usize::MAX } else { self.most.saturating_sub(self.open) }
    }

    /// The first in line, if there is a room for it. (It wakes the next one.)
    fn first(&self) -> Option<Waker> {
        self.waiting.front().filter(|_| self.free() > 0).map(|(_, waker)| waker.clone())
    }
}

/// The place of an open connection. It is free again when this is dropped.
pub(crate) struct Room {
    rooms: Arc<Rooms>,
    /// Whether it is counted in `closing`: it was chosen to be closed.
    closing: AtomicBool,
}

impl Drop for Room {
    fn drop(&mut self) {
        let first = {
            let mut taken = self.rooms.lock();
            taken.open -= 1;
            if self.closing.load(Ordering::Relaxed) {
                taken.closing -= 1;
            }
            taken.first()
        };
        first.into_iter().for_each(Waker::wake);
    }
}

impl Rooms {
    pub(crate) fn new(most: u32) -> Rooms {
        Rooms(Mutex::new(Taken { most: most as usize, ..Taken::default() }))
    }

    fn lock(&self) -> MutexGuard<'_, Taken> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Room for one more connection. `wanted` is called if it has to wait: a resting connection is to be
    /// [closed](Room::is_wanted).
    pub(crate) async fn take(self: &Arc<Self>, wanted: impl FnOnce()) -> Room {
        let (mut me, mut wanted) = (InLine { rooms: self, number: None }, Some(wanted));
        poll_fn(|cx| {
            if me.take(cx.waker()) {
                return Poll::Ready(Room { rooms: self.clone(), closing: AtomicBool::new(false) });
            }
            // In line first: whoever closes a connection from now on sees that somebody waits.
            if let Some(wanted) = wanted.take() {
                wanted();
            }
            Poll::Pending
        })
        .await
    }

    /// The limit has changed. (Connections that are too many now stay until somebody waits.)
    pub(crate) fn set_most(&self, most: u32) {
        let first = {
            let mut taken = self.lock();
            taken.most = most as usize;
            taken.first()
        };
        first.into_iter().for_each(Waker::wake);
    }
}

impl Room {
    /// Whether this connection, which rests, has to be closed for somebody who waits. It counts as
    /// closed then.
    pub(crate) fn is_wanted(&self) -> bool {
        // Chosen already: it is closing, and it is counted once.
        if self.closing.load(Ordering::Relaxed) {
            return false;
        }
        let mut taken = self.rooms.lock();
        let needed = if taken.most == 0 { 0 } else { (taken.open + taken.waiting.len()).saturating_sub(taken.most) };
        let closes = !taken.waiting.is_empty() && needed > taken.closing;
        if closes {
            taken.closing += 1;
            self.closing.store(true, Ordering::Relaxed);
        }
        closes
    }
}

/// One who waits, or is about to.
struct InLine<'a> {
    rooms: &'a Rooms,
    number: Option<u64>,
}

impl InLine<'_> {
    /// Takes a room if there is one and nobody has waited for it longer, or gets in line.
    fn take(&mut self, waker: &Waker) -> bool {
        let next = {
            let mut taken = self.rooms.lock();
            let at = self.number.and_then(|n| taken.waiting.iter().position(|w| w.0 == n));
            if taken.free() <= at.unwrap_or(taken.waiting.len()) {
                match at {
                    Some(at) => taken.waiting[at].1.clone_from(waker),
                    None => {
                        let number = taken.next;
                        taken.next += 1;
                        taken.waiting.push_back((number, waker.clone()));
                        self.number = Some(number);
                    }
                }
                return false;
            }
            taken.open += 1;
            if let Some(at) = at {
                taken.waiting.remove(at);
            }
            self.number = None;
            taken.first()
        };
        next.into_iter().for_each(Waker::wake);
        true
    }
}

impl Drop for InLine<'_> {
    /// It waits no longer. If it had been woken for a room, that is for the next one.
    fn drop(&mut self) {
        let Some(number) = self.number else { return };
        let next = {
            let mut taken = self.rooms.lock();
            taken.waiting.retain(|w| w.0 != number);
            taken.first()
        };
        next.into_iter().for_each(Waker::wake);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::rc::Rc;
    use std::time::Duration;
    use uniproxy_rt as rt;

    /// Nobody closes a connection here: they wait in vain, or for a room that is dropped.
    async fn soon(rooms: &Arc<Rooms>) -> Option<Room> {
        rt::timeout(Duration::from_millis(5), rooms.take(|| {})).await.ok()
    }

    /// The connections that are open, those that are being closed, and those who wait.
    fn state(rooms: &Rooms) -> [usize; 3] {
        let taken = rooms.lock();
        [taken.open, taken.closing, taken.waiting.len()]
    }

    #[test]
    fn there_are_never_more_than_the_limit_and_the_first_in_line_is_the_next() {
        rt::block_on(async {
            let rooms = Arc::new(Rooms::new(2));
            let (a, b) = (soon(&rooms).await.unwrap(), soon(&rooms).await.unwrap());
            assert!(soon(&rooms).await.is_none());
            assert_eq!(state(&rooms), [2, 0, 0], "who gives up leaves the line");

            let order = Rc::new(RefCell::new(Vec::new()));
            for name in ["first", "second", "third"] {
                let (rooms, order) = (rooms.clone(), order.clone());
                rt::spawn(async move {
                    let _room = rooms.take(|| {}).await;
                    order.borrow_mut().push(name);
                    assert!(state(&rooms)[0] <= 2);
                    rt::sleep(Duration::from_millis(1)).await;
                });
            }
            rt::sleep(Duration::from_millis(5)).await;
            assert!(order.borrow().is_empty());
            drop(a);
            let late = rt::timeout(Duration::from_secs(10), rooms.take(|| {})).await.ok();
            assert!(late.is_some());
            assert_eq!(*order.borrow(), ["first", "second", "third"]);
            drop((b, late));
            assert_eq!(state(&rooms), [0, 0, 0]);
        });
    }

    /// One who was let in and gives up in the same moment does not take the room along.
    #[test]
    fn a_room_that_nobody_takes_is_for_the_next() {
        rt::block_on(async {
            let rooms = Arc::new(Rooms::new(1));
            let room = soon(&rooms).await.unwrap();
            let gives_up = rt::spawn({
                let rooms = rooms.clone();
                async move { std::mem::forget(rooms.take(|| {}).await) }
            });
            let got = Rc::new(RefCell::new(None));
            rt::spawn({
                let (rooms, got) = (rooms.clone(), got.clone());
                async move { *got.borrow_mut() = Some(rooms.take(|| {}).await) }
            });
            rt::sleep(Duration::from_millis(5)).await;
            assert_eq!(state(&rooms), [1, 0, 2]);
            drop(room);
            gives_up.abort();
            rt::sleep(Duration::from_millis(5)).await;
            assert!(got.borrow().is_some());
        });
    }

    /// One connection is closed for one who waits, and more only if the limit has been lowered.
    #[test]
    fn as_many_are_closed_as_are_needed() {
        rt::block_on(async {
            let rooms = Arc::new(Rooms::new(3));
            let mut open = Vec::new();
            for _ in 0..3 {
                open.push(soon(&rooms).await.unwrap());
            }
            let wanted = |open: &[Room]| open.iter().filter(|room| room.is_wanted()).count();
            assert_eq!(wanted(&open), 0, "nobody waits");
            rt::spawn({
                let rooms = rooms.clone();
                async move { std::mem::forget(rooms.take(|| {}).await) }
            });
            rt::sleep(Duration::from_millis(5)).await;
            assert_eq!([(); 2].map(|()| wanted(&open)), [1, 0]);
            rooms.set_most(2);
            assert_eq!([(); 2].map(|()| wanted(&open)), [1, 0], "one more than before");
            // One that was not chosen leaves: the chosen ones are still closing.
            open.pop();
            rt::sleep(Duration::from_millis(5)).await;
            assert_eq!(state(&rooms), [2, 2, 1]);
            // A chosen one leaves: the one who waits takes its place, and the count follows.
            open.pop();
            rt::sleep(Duration::from_millis(5)).await;
            assert_eq!(state(&rooms), [2, 1, 0]);
        });
    }

    /// A connection that was not chosen to close leaves while another one is closing: the count of
    /// closing ones stays, and a third connection is not closed too.
    #[test]
    fn a_room_that_was_not_chosen_does_not_change_the_closing_count() {
        rt::block_on(async {
            let rooms = Arc::new(Rooms::new(2));
            let (chosen, other) = (soon(&rooms).await.unwrap(), soon(&rooms).await.unwrap());
            let got = Rc::new(RefCell::new(None));
            rt::spawn({
                let (rooms, got) = (rooms.clone(), got.clone());
                async move { *got.borrow_mut() = Some(rooms.take(|| {}).await) }
            });
            rt::sleep(Duration::from_millis(5)).await;
            assert!(chosen.is_wanted());
            assert_eq!(state(&rooms), [2, 1, 1]);
            drop(other);
            rt::sleep(Duration::from_millis(5)).await;
            assert_eq!(state(&rooms), [2, 1, 0], "the one who waited has its room, the chosen one is still closing");
            let waited = got.borrow_mut().take().expect("room for the one who waited");
            let next = Rc::new(RefCell::new(None));
            rt::spawn({
                let (rooms, next) = (rooms.clone(), next.clone());
                async move { *next.borrow_mut() = Some(rooms.take(|| {}).await) }
            });
            rt::sleep(Duration::from_millis(5)).await;
            assert!(!waited.is_wanted(), "one connection is closing already: no second one for this waiter");
            drop(chosen);
            rt::sleep(Duration::from_millis(5)).await;
            assert_eq!(state(&rooms), [2, 0, 0]);
            assert!(next.borrow().is_some());
        });
    }

    #[test]
    fn a_limit_that_is_lifted_lets_all_in() {
        rt::block_on(async {
            let rooms = Arc::new(Rooms::new(1));
            let _room = soon(&rooms).await.unwrap();
            for _ in 0..3 {
                let rooms = rooms.clone();
                rt::spawn(async move { std::mem::forget(rooms.take(|| {}).await) });
            }
            rt::sleep(Duration::from_millis(5)).await;
            assert_eq!(state(&rooms), [1, 0, 3]);
            rooms.set_most(0);
            rt::sleep(Duration::from_millis(5)).await;
            assert_eq!(state(&rooms), [4, 0, 0]);
        });
    }
}
