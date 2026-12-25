//! Work that has to wait for a disk, done beside the event loops.
//!
//! A few threads for the whole process, started when there is work and gone when there has been
//! none for a while. However slow the disk is, only those who wait for it wait.

use std::collections::VecDeque;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use crate::channel::channel;

/// Threads at work at the same time. They wait more than they compute, so that this has nothing to
/// do with the number of processors.
const MOST: usize = 16;
/// How long a thread waits for more.
const IDLE: Duration = Duration::from_secs(30);

type Job = Box<dyn FnOnce() + Send>;

struct Helpers {
    jobs: VecDeque<Job>,
    threads: usize,
    /// Of `threads`, those that wait for a job.
    idle: usize,
}

static HELPERS: Mutex<Helpers> = Mutex::new(Helpers { jobs: VecDeque::new(), threads: 0, idle: 0 });
static WORK: Condvar = Condvar::new();

fn helpers() -> MutexGuard<'static, Helpers> {
    HELPERS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Does `work` on another thread. `None` if it panicked, or if there is no thread to do it. Who
/// waits for a request has at most one of these under way: that bounds their number. What nobody
/// waits for any more when its turn comes is not done.
pub async fn aside<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    let (done, result) = channel();
    // A panic, and a job that nobody takes, drop `done`: that ends the wait below.
    submit(Box::new(move || {
        if done.is_wanted() {
            done.send(work());
        }
    }));
    result.recv().await
}

fn submit(job: Job) {
    let mut all = helpers();
    all.jobs.push_back(job);
    if all.jobs.len() <= all.idle {
        drop(all);
        return WORK.notify_one();
    }
    if all.threads < MOST {
        all.threads += 1;
        if std::thread::Builder::new().name("uniproxy-aside".into()).spawn(help).is_err() {
            all.threads -= 1;
            if all.threads == 0 {
                all.jobs.clear();
            }
        }
    }
}

fn help() {
    let mut all = helpers();
    loop {
        if let Some(job) = all.jobs.pop_front() {
            drop(all);
            let _ = catch_unwind(AssertUnwindSafe(job));
            all = helpers();
            continue;
        }
        all.idle += 1;
        let (back, waited) = WORK.wait_timeout(all, IDLE).unwrap_or_else(PoisonError::into_inner);
        all = back;
        all.idle -= 1;
        if waited.timed_out() && all.jobs.is_empty() {
            all.threads -= 1;
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    use std::time::Instant;

    #[test]
    fn the_loop_goes_on_while_others_work() {
        crate::block_on(async {
            let (done, results) = channel();
            for i in 0..40u32 {
                let done = done.clone();
                crate::spawn(async move {
                    let twice = aside(move || {
                        std::thread::sleep(Duration::from_millis(20));
                        i * 2
                    });
                    done.send((i, twice.await));
                });
            }
            let began = Instant::now();
            crate::sleep(Duration::from_millis(1)).await;
            assert!(began.elapsed() < Duration::from_millis(400), "40 times 20 ms were not waited for here");
            for _ in 0..40 {
                let (i, twice) = results.recv().await.unwrap();
                assert_eq!(twice, Some(i * 2));
            }
        });
        assert!(helpers().threads <= MOST);
    }

    #[test]
    fn a_panic_is_an_answer_and_costs_no_thread() {
        crate::block_on(async {
            for _ in 0..2 * MOST {
                assert_eq!(aside(|| -> u32 { panic!("on purpose") }).await, None);
            }
            assert_eq!(aside(|| 1).await, Some(1));
        });
    }

    #[test]
    fn what_nobody_waits_for_is_not_done() {
        static DONE: AtomicUsize = AtomicUsize::new(0);
        crate::block_on(async {
            let slow = || std::thread::sleep(Duration::from_millis(50));
            for _ in 0..10 * MOST {
                let work = move || (slow(), DONE.fetch_add(1, SeqCst));
                assert!(crate::timeout(Duration::from_millis(1), std::pin::pin!(aside(work))).await.is_err());
            }
            aside(|| ()).await;
        });
        assert!(DONE.load(SeqCst) <= 5 * MOST, "{DONE:?}");
    }

    #[test]
    fn who_leaves_does_not_stop_the_work_of_others() {
        static DONE: AtomicUsize = AtomicUsize::new(0);
        crate::block_on(async {
            let gone = crate::timeout(Duration::from_millis(1), aside(|| std::thread::sleep(Duration::from_millis(50)))).await;
            assert!(gone.is_err());
            aside(|| DONE.fetch_add(1, SeqCst)).await;
        });
        assert_eq!(DONE.load(SeqCst), 1);
    }
}
