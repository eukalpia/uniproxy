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
/// Most waiting jobs kept in memory at once: when every helper is busy on slow I/O, new callers
/// get `None` instead of growing the queue without bound. Generous enough for heavy concurrent
/// static-file bursts.
const MAX_QUEUED: usize = 8192;
/// How long a thread waits for more.
const IDLE: Duration = Duration::from_secs(30);

trait Task: Send {
    fn is_wanted(&self) -> bool;
    fn run(self: Box<Self>);
}

struct Work<F, T> {
    work: F,
    done: crate::channel::Sender<T>,
}

impl<F: FnOnce() -> T + Send, T: Send> Task for Work<F, T> {
    fn is_wanted(&self) -> bool {
        self.done.is_wanted()
    }

    fn run(self: Box<Self>) {
        if self.done.is_wanted() {
            self.done.send((self.work)());
        }
    }
}

type Job = Box<dyn Task>;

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

/// Does `work` on another thread. `None` if it panicked, if the helper queue is full, or if there
/// is no thread to do it. What nobody waits for any more when its turn comes is not done.
pub async fn aside<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    let (done, result) = channel();
    // A panic, a full queue, and a job that nobody takes drop `done`: that ends the wait below.
    submit(Box::new(Work { work, done }));
    result.recv().await
}

struct Errand<F>(F);

impl<F: FnOnce() + Send> Task for Errand<F> {
    fn is_wanted(&self) -> bool {
        true
    }

    fn run(self: Box<Self>) {
        (self.0)();
    }
}

/// Has `work` done on another thread, and does not wait for it. Work that cannot be done, for the reasons
/// that [`aside`] has, is dropped.
pub fn in_background(work: impl FnOnce() + Send + 'static) {
    submit(Box::new(Errand(work)));
}

fn submit(job: Job) {
    let mut all = helpers();
    if all.jobs.len() >= MAX_QUEUED {
        all.jobs.retain(|j| j.is_wanted());
        if all.jobs.len() >= MAX_QUEUED {
            drop(all); // the job may do something when it is dropped
            return;
        }
    }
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
            let _ = catch_unwind(AssertUnwindSafe(|| job.run()));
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

    // Tests here share the process-wide `HELPERS` pool; serialize tests that saturate it.
    static SERIAL: Mutex<()> = Mutex::new(());

    #[test]
    fn the_loop_goes_on_while_others_work() {
        let _serial = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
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
    fn work_that_nobody_waits_for_is_done_all_the_same() {
        let _serial = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
        let (done, results) = std::sync::mpsc::channel();
        in_background(|| panic!("on purpose"));
        in_background(move || done.send(std::thread::current().id()).unwrap());
        assert_ne!(results.recv_timeout(Duration::from_secs(10)).unwrap(), std::thread::current().id());
    }

    #[test]
    fn a_panic_is_an_answer_and_costs_no_thread() {
        let _serial = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
        crate::block_on(async {
            for _ in 0..2 * MOST {
                assert_eq!(aside(|| -> u32 { panic!("on purpose") }).await, None);
            }
            assert_eq!(aside(|| 1).await, Some(1));
        });
    }

    #[test]
    fn what_nobody_waits_for_is_not_done() {
        let _serial = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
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
        let _serial = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
        static DONE: AtomicUsize = AtomicUsize::new(0);
        crate::block_on(async {
            let gone = crate::timeout(Duration::from_millis(1), aside(|| std::thread::sleep(Duration::from_millis(50)))).await;
            assert!(gone.is_err());
            aside(|| DONE.fetch_add(1, SeqCst)).await;
        });
        assert_eq!(DONE.load(SeqCst), 1);
    }

    #[test]
    fn queue_is_bounded_when_all_helpers_are_busy() {
        let _serial = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
        use std::sync::Arc;
        struct Release(Arc<(Mutex<bool>, Condvar)>);
        impl Drop for Release {
            fn drop(&mut self) {
                let (m, cv) = &*self.0;
                *m.lock().unwrap() = true;
                cv.notify_all();
            }
        }
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let _release = Release(gate.clone());
        let entered = Arc::new(AtomicUsize::new(0));
        // Hold every helper thread busy on a condition variable.
        let mut busy = Vec::new();
        for _ in 0..MOST {
            let gate = gate.clone();
            let entered = entered.clone();
            let (done, rx) = channel();
            submit(Box::new(Work {
                work: move || {
                    entered.fetch_add(1, SeqCst);
                    let (m, cv) = &*gate;
                    let mut open = m.lock().unwrap();
                    while !*open {
                        open = cv.wait(open).unwrap();
                    }
                },
                done,
            }));
            busy.push(rx);
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        while entered.load(SeqCst) < MOST {
            assert!(Instant::now() < deadline, "helpers did not start");
            std::thread::sleep(Duration::from_millis(2));
        }
        // Enqueue far more wanted jobs than a bounded queue should hold: overflow must return None.
        const EXCESS: usize = MAX_QUEUED + 200;
        let submitted = Arc::new(AtomicUsize::new(0));
        let mut results = Vec::with_capacity(EXCESS);
        crate::block_on(async {
            let (done, rx) = channel();
            for _ in 0..EXCESS {
                let done = done.clone();
                let submitted = submitted.clone();
                crate::spawn(async move {
                    submitted.fetch_add(1, SeqCst);
                    done.send(aside(|| 1u8).await);
                });
            }
            while submitted.load(SeqCst) < EXCESS {
                crate::yield_now().await;
            }
            // One more yield so every spawned task has reached its first poll of `aside`.
            crate::yield_now().await;
            let queued = helpers().jobs.len();
            assert!(queued <= MAX_QUEUED, "aside queue grew unboundedly to {queued}");
            drop(_release);
            for _ in 0..EXCESS {
                results.push(rx.recv().await.unwrap());
            }
        });
        assert!(results.iter().any(Option::is_none), "overflowing jobs must be refused with None");
        assert!(results.contains(&Some(1)), "queued jobs must still complete");
    }

    #[test]
    fn honest_burst_of_many_concurrent_jobs_all_complete() {
        let _serial = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
        const BURST: usize = 500;
        crate::block_on(async {
            let (done, rx) = channel();
            for i in 0..BURST {
                let done = done.clone();
                crate::spawn(async move {
                    done.send(aside(move || i * 2).await);
                });
            }
            let mut got = 0usize;
            for _ in 0..BURST {
                assert!(rx.recv().await.unwrap().is_some());
                got += 1;
            }
            assert_eq!(got, BURST);
        });
    }
}
