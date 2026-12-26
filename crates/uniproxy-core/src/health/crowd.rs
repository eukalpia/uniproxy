//! `limits.max_checks` (HAProxy `tune.max-checks-per-thread`): how many checks run at a time on a
//! thread. The others wait for their turn, and their timeouts begin with it.

use std::sync::atomic::{AtomicU32, Ordering::Relaxed};

use super::turns::{Turn, Turns};

/// 0: any number.
static MOST: AtomicU32 = AtomicU32::new(0);

/// Sets the limit of the process.
pub fn set_most(checks: u32) {
    MOST.store(checks, Relaxed);
}

thread_local! {
    static CROWD: Turns = Turns::default();
}

/// The place of a check that runs. `None` without a limit.
pub(super) async fn place() -> Option<Turn> {
    match MOST.load(Relaxed) {
        0 => None,
        most => Some(CROWD.with(|crowd| crowd.wait(most)).await),
    }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::future::{Future, poll_fn};
    use std::rc::Rc;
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
                    let _place = place().await;
                    std::future::pending::<()>().await;
                });
                for _ in 0..20 {
                    let (now, peak, done) = (now.clone(), peak.clone(), done.clone());
                    rt::spawn(async move {
                        let _place = place().await;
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

    /// Two hundred that wait for one place are polled when they come, when they are the next, and when they have it: a place that is free
    /// does not wake all of them.
    async fn in_turn() {
        if MOST.load(Relaxed) == 0 {
            return;
        }
        let (polls, order) = (Rc::new(Cell::new(0)), Rc::new(RefCell::new(Vec::new())));
        let tasks: Vec<_> = (0..200)
            .map(|i| {
                let (polls, order) = (polls.clone(), order.clone());
                rt::spawn(async move {
                    let mut wait = std::pin::pin!(place());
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
        assert!(polls.get() <= 600, "{}", polls.get());
    }
}
