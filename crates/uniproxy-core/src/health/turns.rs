//! Places for so many at a time. They go to those who wait in the order in which these have come, and
//! nobody who comes later, or comes back, takes one before them.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};

#[derive(Clone, Default)]
pub(super) struct Turns(Arc<Mutex<State>>);

#[derive(Default)]
struct State {
    running: u32,
    /// How many have asked so far.
    asked: u64,
    /// By their numbers.
    waiting: BTreeMap<u64, Waker>,
}

/// The place of one who has his turn. It is free again when this is dropped.
pub(super) struct Turn(Turns);

/// Somebody who waits, no longer than this lives.
pub(super) struct Asks {
    turns: Turns,
    most: u32,
    number: Option<u64>,
}

impl Turns {
    /// A place among `most`, when it is free.
    pub(super) fn wait(&self, most: u32) -> Asks {
        Asks { turns: self.clone(), most: most.max(1), number: None }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The first in line looks whether there is a place now.
    fn call(&self) {
        let first = self.lock().waiting.first_key_value().map(|(_, waker)| waker.clone());
        if let Some(waker) = first {
            waker.wake();
        }
    }
}

impl Future for Asks {
    type Output = Turn;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Turn> {
        let turns = self.turns.clone();
        let mut state = turns.lock();
        let number = *self.number.get_or_insert_with(|| {
            state.asked += 1;
            state.asked
        });
        let is_first = state.waiting.keys().next().is_none_or(|first| number <= *first);
        if !is_first || state.running >= self.most {
            state.waiting.insert(number, cx.waker().clone());
            return Poll::Pending;
        }
        state.running += 1;
        state.waiting.remove(&number);
        self.number = None;
        drop(state);
        // There may be a place for the next one as well.
        turns.call();
        Poll::Ready(Turn(turns))
    }
}

impl Drop for Asks {
    fn drop(&mut self) {
        if let Some(number) = self.number {
            self.turns.lock().waiting.remove(&number);
            // It may have been called, and has not looked.
            self.turns.call();
        }
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        self.0.lock().running -= 1;
        self.0.call();
    }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::rc::Rc;
    use std::time::Duration;

    use uniproxy_rt as rt;

    use super::*;

    #[test]
    fn so_many_have_a_turn_at_a_time_and_nobody_is_forgotten() {
        rt::block_on(async {
            let turns = Turns::default();
            let (now, peak, done) = (Rc::new(Cell::new(0)), Rc::new(Cell::new(0)), Rc::new(Cell::new(0)));
            for n in 0..200 {
                let (turns, now, peak, done) = (turns.clone(), now.clone(), peak.clone(), done.clone());
                rt::spawn(async move {
                    // Some lose their patience, before they are called or just then.
                    if n % 3 == 0 {
                        let _ = rt::timeout(Duration::from_millis(n % 7), turns.wait(3)).await;
                        return done.set(done.get() + 1);
                    }
                    let _turn = turns.wait(3).await;
                    now.set(now.get() + 1);
                    peak.set(peak.get().max(now.get()));
                    rt::sleep(Duration::from_millis(1)).await;
                    now.set(now.get() - 1);
                    done.set(done.get() + 1);
                });
            }
            let began = rt::now();
            while done.get() < 200 {
                assert!(began.elapsed() < Duration::from_secs(20), "{} of 200", done.get());
                rt::sleep(Duration::from_millis(1)).await;
            }
            assert_eq!(peak.get(), 3);
            let state = turns.lock();
            assert_eq!((state.running, state.waiting.len()), (0, 0));
        });
    }

    /// Two who ask again as soon as they are done do not keep the place between them.
    #[test]
    fn who_comes_back_is_behind_those_who_wait() {
        rt::block_on(async {
            let (turns, order) = (Turns::default(), Rc::new(RefCell::new(Vec::new())));
            for name in ["a", "b", "c"] {
                let (turns, order) = (turns.clone(), order.clone());
                rt::spawn(async move {
                    for _ in 0..3 {
                        let turn = turns.wait(1).await;
                        order.borrow_mut().push(name);
                        rt::sleep(Duration::from_millis(1)).await;
                        drop(turn);
                    }
                });
            }
            rt::sleep(Duration::from_millis(1)).await;
            let began = rt::now();
            while order.borrow().len() < 9 {
                assert!(began.elapsed() < Duration::from_secs(20));
                rt::sleep(Duration::from_millis(1)).await;
            }
            assert_eq!(order.borrow().concat(), "abcabcabc");
        });
    }
}
