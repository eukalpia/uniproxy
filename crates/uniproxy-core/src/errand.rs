//! Errands: what one thread asks of all threads that have connections. Each thread keeps its own
//! lists, which no other one touches, so that a request pays for no lock; who wants something of
//! them sends a closure, and every thread runs it between its other tasks.

use std::cell::Cell;
use std::future::poll_fn;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::task::{Poll, Waker};
use std::time::Duration;

use uniproxy_rt as rt;

type Errand = Box<dyn FnOnce() + Send>;

/// What a thread has been asked to do.
#[derive(Default)]
struct Inbox(Mutex<Waiting>);

#[derive(Default)]
struct Waiting {
    /// Somebody looks into it.
    open: bool,
    errands: Vec<Errand>,
    waker: Option<Waker>,
}

impl Inbox {
    fn lock(&self) -> MutexGuard<'_, Waiting> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    async fn next(&self) -> Vec<Errand> {
        poll_fn(|cx| {
            let mut waiting = self.lock();
            if waiting.errands.is_empty() {
                waiting.waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            Poll::Ready(std::mem::take(&mut waiting.errands))
        })
        .await
    }
}

/// The inboxes of all threads that have run errands.
static THREADS: Mutex<Vec<Weak<Inbox>>> = Mutex::new(Vec::new());

struct Here {
    inbox: Arc<Inbox>,
    served: Cell<bool>,
}

thread_local! {
    static HERE: Here = {
        let inbox = Arc::new(Inbox::default());
        THREADS.lock().unwrap_or_else(PoisonError::into_inner).push(Arc::downgrade(&inbox));
        Here { inbox, served: Cell::new(false) }
    };
}

/// This thread runs errands from now on, for as long as its event loop runs. Costs nothing when
/// it does already.
pub(crate) fn take_part() {
    HERE.with(|here| {
        if !here.served.replace(true) {
            here.inbox.lock().open = true;
            rt::spawn(run(Served(here.inbox.clone())));
        }
    });
}

/// The next connection starts the task again when this one has ended with its event loop. What
/// has not been run by then is dropped, for nobody will.
struct Served(Arc<Inbox>);

impl Drop for Served {
    fn drop(&mut self) {
        let _ = HERE.try_with(|here| here.served.set(false));
        let left = {
            let mut waiting = self.0.lock();
            waiting.open = false;
            std::mem::take(&mut waiting.errands)
        };
        drop(left);
    }
}

async fn run(served: Served) {
    loop {
        for errand in served.0.next().await {
            errand();
        }
    }
}

/// Has every thread that takes part run what `errand` gives, this one too.
pub(crate) fn send<F: FnOnce() + Send + 'static>(errand: impl Fn() -> F) {
    let inboxes: Vec<Arc<Inbox>> = {
        let mut threads = THREADS.lock().unwrap_or_else(PoisonError::into_inner);
        threads.retain(|inbox| inbox.strong_count() > 0);
        threads.iter().filter_map(Weak::upgrade).collect()
    };
    for inbox in inboxes {
        let errand = errand();
        let waker = {
            let mut waiting = inbox.lock();
            if !waiting.open {
                continue;
            }
            waiting.errands.push(Box::new(errand));
            waiting.waker.take()
        };
        waker.into_iter().for_each(Waker::wake);
    }
}

/// How long a thread may take for its answer: it is stuck, or much too busy to be asked.
const PATIENCE: Duration = Duration::from_secs(1);

/// The answers of the threads to `question`, in no order; without those that say nothing in time.
pub(crate) async fn ask<T: Send + 'static>(question: impl Fn() -> T + Send + Sync + 'static) -> Vec<T> {
    let (question, answers) = (Arc::new(question), Arc::new(Answers::<T>::default()));
    send(|| {
        let (question, reply) = (question.clone(), Reply::to(&answers));
        move || reply.0.lock().given.push(question())
    });
    let _ = rt::timeout(PATIENCE, poll_fn(|cx| answers.all_in(cx.waker()))).await;
    std::mem::take(&mut answers.lock().given)
}

struct Answers<T>(Mutex<Given<T>>);

struct Given<T> {
    given: Vec<T>,
    /// How many have been asked and are not done.
    left: usize,
    waker: Option<Waker>,
}

impl<T> Default for Answers<T> {
    fn default() -> Self {
        Answers(Mutex::new(Given { given: Vec::new(), left: 0, waker: None }))
    }
}

impl<T> Answers<T> {
    fn lock(&self) -> MutexGuard<'_, Given<T>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn all_in(&self, waker: &Waker) -> Poll<()> {
        let mut answers = self.lock();
        if answers.left == 0 {
            return Poll::Ready(());
        }
        answers.waker = Some(waker.clone());
        Poll::Pending
    }
}

/// One thread's part. It is done when this is dropped, with an answer or without.
struct Reply<T>(Arc<Answers<T>>);

impl<T> Reply<T> {
    fn to(answers: &Arc<Answers<T>>) -> Reply<T> {
        answers.lock().left += 1;
        Reply(answers.clone())
    }
}

impl<T> Drop for Reply<T> {
    fn drop(&mut self) {
        let waker = {
            let mut answers = self.0.lock();
            answers.left -= 1;
            if answers.left == 0 { answers.waker.take() } else { None }
        };
        waker.into_iter().for_each(Waker::wake);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    /// A thread with an event loop that takes part until the sender is dropped.
    fn thread(name: &'static str) -> (mpsc::Sender<()>, std::thread::JoinHandle<()>) {
        let ((stop, stopped), (ready, is_ready)) = (mpsc::channel(), mpsc::channel());
        let body = move || {
            NAME.with(|n| n.set(name));
            rt::block_on(async move {
                take_part();
                ready.send(()).unwrap();
                while stopped.try_recv() != Err(mpsc::TryRecvError::Disconnected) {
                    rt::sleep(Duration::from_millis(1)).await;
                }
            });
        };
        let thread = std::thread::spawn(body);
        is_ready.recv().unwrap();
        (stop, thread)
    }

    thread_local! {
        static NAME: Cell<&'static str> = const { Cell::new("") };
    }

    fn names() -> Vec<&'static str> {
        let ask = async { ask(|| NAME.with(Cell::get)).await };
        // Other tests of this process may take part as well.
        let mut names: Vec<_> = rt::block_on(ask).into_iter().filter(|n| n.starts_with("errand-")).collect();
        names.sort();
        names
    }

    #[test]
    fn every_thread_answers_and_one_that_has_ended_is_not_waited_for() {
        let (a, b) = (thread("errand-a"), thread("errand-b"));
        assert_eq!(names(), ["errand-a", "errand-b"]);
        drop(a.0);
        a.1.join().unwrap();
        let since = std::time::Instant::now();
        assert_eq!(names(), ["errand-b"]);
        assert!(since.elapsed() < PATIENCE);
        drop(b.0);
        b.1.join().unwrap();
    }

    #[test]
    fn an_event_loop_that_starts_again_on_the_same_thread_takes_part_again() {
        for _ in 0..2 {
            let given = rt::block_on(async {
                take_part();
                NAME.with(|n| n.set("again"));
                ask(|| NAME.with(Cell::get)).await
            });
            assert!(given.contains(&"again"));
        }
    }
}
