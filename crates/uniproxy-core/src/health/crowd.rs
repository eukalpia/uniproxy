//! `limits.max_checks` (HAProxy `tune.max-checks-per-thread`): how many checks run at a time on a
//! thread. The others wait for their turn, and their timeouts begin with it.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::future::poll_fn;
use std::rc::Rc;
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
use std::task::{Poll, Waker};

/// 0: any number.
static MOST: AtomicU32 = AtomicU32::new(0);

/// Sets the limit of the process.
pub fn set_most(checks: u32) {
    MOST.store(checks, Relaxed);
}

#[derive(Default)]
struct Crowd {
    running: u32,
    /// Those who came first are in front.
    waiting: VecDeque<Rc<Turn>>,
}

/// One who waits. If nobody but the line has it, it has gone.
#[derive(Default)]
struct Turn {
    /// The place of somebody who is done is its own now.
    has_come: Cell<bool>,
    waker: RefCell<Option<Waker>>,
}

/// Until it is dropped it has a turn that may come, and passes that on if nobody takes it.
struct Waiting(Option<Rc<Turn>>);

impl Drop for Waiting {
    fn drop(&mut self) {
        if self.0.take().is_some_and(|turn| turn.has_come.get()) {
            drop(Place);
        }
    }
}

thread_local! {
    static CROWD: RefCell<Crowd> = RefCell::default();
}

/// The place of a check that runs.
pub(super) struct Place;

impl Place {
    /// Waits for one. `None` without a limit.
    pub async fn wait() -> Option<Place> {
        if MOST.load(Relaxed) == 0 {
            return None;
        }
        let turn = CROWD.with_borrow_mut(|crowd| {
            if crowd.running < MOST.load(Relaxed) {
                crowd.running += 1;
                return None;
            }
            let turn = Rc::new(Turn::default());
            crowd.waiting.push_back(turn.clone());
            Some(turn)
        });
        let mut waiting = Waiting(turn);
        poll_fn(|cx| match &waiting.0 {
            Some(turn) if !turn.has_come.get() => {
                turn.waker.replace(Some(cx.waker().clone()));
                Poll::Pending
            }
            _ => Poll::Ready(()),
        })
        .await;
        waiting.0 = None;
        Some(Place)
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        // It goes to the first who is still there, and nobody else has to look.
        let next = CROWD.with_borrow_mut(|crowd| {
            while let Some(turn) = crowd.waiting.pop_front() {
                if Rc::strong_count(&turn) > 1 {
                    return Some(turn);
                }
            }
            crowd.running -= 1;
            None
        });
        if let Some(turn) = next {
            turn.has_come.set(true);
            turn.waker.take().into_iter().for_each(Waker::wake);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::time::Duration;

    use uniproxy_rt as rt;

    use super::*;

    /// (One test: the limit is that of the process.) Of those who wait only the one whose turn it is runs, and one that
    /// goes when its turn has come passes it on.
    #[test]
    fn so_many_checks_run_at_a_time_and_every_one_has_its_turn() {
        rt::block_on(async {
            for (most, peak_wanted) in [(3, 3), (0, 20)] {
                set_most(most);
                let (now, peak, done) = (Rc::new(Cell::new(0)), Rc::new(Cell::new(0)), Rc::new(Cell::new(0)));
                let given_up = rt::spawn(async {
                    let _place = Place::wait().await;
                    std::future::pending::<()>().await;
                });
                for _ in 0..20 {
                    let (now, peak, done) = (now.clone(), peak.clone(), done.clone());
                    rt::spawn(async move {
                        let _place = Place::wait().await;
                        now.set(now.get() + 1);
                        peak.set(peak.get().max(now.get()));
                        rt::sleep(Duration::from_millis(2)).await;
                        now.set(now.get() - 1);
                        done.set(done.get() + 1);
                    });
                }
                rt::sleep(Duration::from_millis(1)).await;
                given_up.abort();
                in_turn().await;
                rt::sleep(Duration::from_millis(100)).await;
                assert_eq!(done.get(), 20);
                assert!(peak.get() <= peak_wanted && peak.get() + 1 >= peak_wanted, "{} at a time, wanted {peak_wanted}", peak.get());
            }
        });
    }

    /// Two hundred that wait for one place are polled twice each: when they come, and when they have it.
    async fn in_turn() {
        if MOST.load(Relaxed) == 0 {
            return;
        }
        let (polls, order) = (Rc::new(Cell::new(0)), Rc::new(RefCell::new(Vec::new())));
        let tasks: Vec<_> = (0..200)
            .map(|i| {
                let (polls, order) = (polls.clone(), order.clone());
                rt::spawn(async move {
                    let mut wait = std::pin::pin!(Place::wait());
                    let place = poll_fn(|cx| {
                        polls.set(polls.get() + 1);
                        wait.as_mut().poll(cx)
                    })
                    .await;
                    order.borrow_mut().push(i);
                    rt::yield_now().await;
                    drop(place);
                })
            })
            .collect();
        rt::yield_now().await;
        // (Some go before their turn, and some at the moment in which it comes.)
        tasks.iter().step_by(7).for_each(|t| t.abort());
        rt::sleep(Duration::from_millis(100)).await;
        let order = order.borrow();
        assert!(order.len() >= 200 - 200usize.div_ceil(7), "{}", order.len());
        assert!(order.is_sorted(), "{order:?}");
        assert!(polls.get() <= 400, "{}", polls.get());
    }
}
