//! `limits.max_checks` (HAProxy `tune.max-checks-per-thread`): how many checks run at a time on a
//! thread. The others wait for their turn, and their timeouts begin with it.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::future::poll_fn;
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
    waiting: VecDeque<Waker>,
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
        poll_fn(|cx| {
            CROWD.with_borrow_mut(|crowd| {
                let most = MOST.load(Relaxed);
                if most == 0 || crowd.running < most {
                    crowd.running += 1;
                    return Poll::Ready(());
                }
                crowd.waiting.push_back(cx.waker().clone());
                Poll::Pending
            })
        })
        .await;
        Some(Place)
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        // All of them are woken: one that has gone meanwhile must not keep the others waiting. (They
        // are as many as there are servers, and come here once a check.)
        let waiting = CROWD.with_borrow_mut(|crowd| {
            crowd.running -= 1;
            std::mem::take(&mut crowd.waiting)
        });
        waiting.into_iter().for_each(Waker::wake);
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::rc::Rc;
    use std::time::Duration;

    use uniproxy_rt as rt;

    use super::*;

    /// (One test: the limit is that of the process.)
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
                rt::sleep(Duration::from_millis(100)).await;
                assert_eq!(done.get(), 20);
                assert!(peak.get() <= peak_wanted && peak.get() + 1 >= peak_wanted, "{} at a time, wanted {peak_wanted}", peak.get());
            }
        });
    }
}
