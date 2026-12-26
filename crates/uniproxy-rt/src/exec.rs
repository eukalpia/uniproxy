//! Per-thread executor: tasks, wakers, the event loop in `block_on`.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll, Wake, Waker};
use std::time::{Duration, Instant};

use uniproxy_buf::BufPool;
use uniproxy_io::{Completion, Driver, Notifier, Op};

use crate::cost::{self, Meter};
use crate::ops::Ops;
use crate::time::Timers;

/// Tasks run per loop iteration before the driver is polled again, so a burst of
/// runnable tasks cannot starve I/O (HAProxy's `tune.runqueue-depth` idea).
const BUDGET: usize = 256;

/// Operations that a task may do at once each time it runs. After these it waits its turn, so
/// that a peer that takes everything as fast as it is sent does not hold up the others.
const AT_ONCE: u32 = 32;

/// With more tasks than this ready, they are a batch: everything is read, then handled, then sent.
/// Each of these finds its code and data in the caches of the processor; to take turns for every
/// message costs a tenth more time. Fewer are not worth the one more look for events that it takes.
const FEW: usize = 4;

/// Buffers handed out by [`buf_pool`]. What peers send in one piece is often 16 KB of something (a TLS
/// record, a frame, a file), and there is a head to it.
const BUF_SIZE: usize = 20 * 1024;
/// Free buffers kept per thread (10 MiB). Larger bursts allocate and free normally.
const BUF_CACHE: usize = 512;
/// The size of a [`large_buf`]: for bodies that come fast, four times fewer system calls.
pub const LARGE_BUF_SIZE: usize = 80 * 1024;
/// As many are in use at a time per thread, at most: 20 MiB, whatever the clients do.
const LARGE_BUF_MOST: usize = 256;
const LARGE_BUF_CACHE: usize = 32;
/// Small buffers for message heads ([`small_buf_pool`]): most request heads fit in 2 KiB, so
/// an idle keep-alive connection holds 2 KiB instead of 16 KiB.
const SMALL_BUF_SIZE: usize = 2 * 1024;
const SMALL_BUF_CACHE: usize = 4096;

/// `(generation << 32) | slot`; `MAIN` is the future passed to `block_on`.
pub(crate) type TaskId = u64;
const MAIN: TaskId = u64::MAX;

/// Who is to be woken: a task of this thread, which takes no more than its number, or anybody.
pub(crate) enum Who {
    Task(TaskId),
    Other(Waker),
}

impl Who {
    /// The same one, for who asks again.
    pub fn renew(&mut self, cx: &Inner, waker: &Waker) {
        match self {
            Who::Task(id) if cx.runs(waker) == Some(*id) => {}
            Who::Other(w) if w.will_wake(waker) => {}
            who => *who = cx.who(waker),
        }
    }

    pub fn wake(self, cx: &Inner) {
        match self {
            Who::Task(id) => schedule_local(cx, id),
            Who::Other(w) => w.wake(),
        }
    }
}

type BoxFuture = Pin<Box<dyn Future<Output = ()>>>;

enum Slot {
    Free,
    Idle(BoxFuture, Waker),
    /// Being polled right now; the future is on the stack of `run_task`.
    Running { aborted: bool },
}

struct Entry {
    /// Counts the tasks this slot has had, so that wake-ups of an earlier one are ignored.
    gen_: u32,
    slot: Slot,
    /// The task is in the run queue. It is there once, however often it was woken: a task
    /// that waits for two things at a time would otherwise add entries faster than it uses
    /// them up, and the queue would grow at the expense of every other task.
    queued: bool,
    /// What it costs, if tasks are measured. While it runs, that is in [`Inner::meter`].
    meter: Option<Box<Meter>>,
}

#[derive(Default)]
struct Tasks {
    slots: Vec<Entry>,
    free: Vec<u32>,
}

impl Tasks {
    /// The task `id`, unless it is over.
    fn get(&mut self, id: TaskId) -> Option<&mut Entry> {
        self.slots.get_mut((id & 0xffff_ffff) as usize).filter(|e| e.gen_ == (id >> 32) as u32)
    }

    /// Ends the task in `slot`; returns what is left of it, to be dropped without a borrow.
    fn release(&mut self, id: TaskId) -> Option<Slot> {
        let e = self.get(id)?;
        let old = std::mem::replace(&mut e.slot, Slot::Free);
        e.meter = None;
        e.gen_ = e.gen_.wrapping_add(1);
        self.free.push((id & 0xffff_ffff) as u32);
        Some(old)
    }
}

/// State shared with wakers on other threads.
pub(crate) struct Remote {
    queue: Mutex<Vec<TaskId>>,
    has_work: AtomicBool,
    notifier: Notifier,
    /// False once the owning runtime has exited: late wakers become no-ops.
    alive: AtomicBool,
}

impl Remote {
    fn push(&self, id: TaskId) {
        if !self.alive.load(Ordering::Acquire) {
            return;
        }
        self.queue.lock().unwrap().push(id);
        self.has_work.store(true, Ordering::Release);
        self.notifier.notify();
    }
}

pub(crate) struct Inner {
    pub driver: RefCell<Driver>,
    pub ops: RefCell<Ops>,
    /// More than [`FEW`] tasks were ready when this turn of the loop began.
    batch: Cell<bool>,
    /// What is left of [`AT_ONCE`] to the task that runs.
    at_once: Cell<u32>,
    pub timers: RefCell<Timers>,
    pub now: Cell<Instant>,
    /// How long the loop has slept since it began.
    slept: Cell<Duration>,
    /// Its turns, and the tasks that it has run in them.
    turns: Cell<(u64, u64)>,
    pub pool: BufPool,
    pub small_pool: BufPool,
    pub large_pool: BufPool,
    pub pipes: RefCell<crate::pipes::Pipes>,
    tasks: RefCell<Tasks>,
    run_queue: RefCell<VecDeque<TaskId>>,
    /// The task that runs, and what its waker points to.
    running: Cell<(TaskId, *const ())>,
    /// What the task that runs costs, if tasks are measured.
    pub(crate) meter: RefCell<Option<Box<Meter>>>,
    main_woken: Cell<bool>,
    /// Those who go on after the next look at the events ([`after_events`](crate::after_events)).
    pub(crate) after_events: RefCell<Vec<Waker>>,
    remote: Arc<Remote>,
}

impl Inner {
    /// Whether the task that runs may do one more operation at once.
    pub fn may_go_on(&self) -> bool {
        !self.batch.get() && self.has_turns()
    }

    /// The task that runs, if `waker` is its own.
    fn runs(&self, waker: &Waker) -> Option<TaskId> {
        let (id, data) = self.running.get();
        (data == waker.data() && !data.is_null()).then_some(id)
    }

    pub fn who(&self, waker: &Waker) -> Who {
        self.runs(waker).map_or_else(|| Who::Other(waker.clone()), Who::Task)
    }

    /// Whether many tasks take turns: what they send goes out together.
    pub fn is_batch(&self) -> bool {
        self.batch.get()
    }

    /// The same for one that has all of a message at hand, which it finishes also in a batch.
    pub fn has_turns(&self) -> bool {
        let left = self.at_once.get();
        self.at_once.set(left.saturating_sub(1));
        left > 0
    }
}

/// Process-wide "stop accepting, finish what is in flight" flag.
static SHUTDOWN: AtomicBool = AtomicBool::new(false);
static SHUTDOWN_BEGAN: OnceLock<Instant> = OnceLock::new();
/// Every running event loop, so a shutdown can wake them all.
static LOOPS: Mutex<Vec<std::sync::Weak<Remote>>> = Mutex::new(Vec::new());

/// Starts a graceful shutdown: every [`wait_shutdown`] future on every thread completes.
/// Callable from any thread (e.g. a signal-handling one).
pub fn begin_shutdown() {
    SHUTDOWN_BEGAN.get_or_init(Instant::now);
    SHUTDOWN.store(true, Ordering::Release);
    let loops = LOOPS.lock().unwrap_or_else(|p| p.into_inner());
    for r in loops.iter().filter_map(std::sync::Weak::upgrade) {
        r.has_work.store(true, Ordering::Release);
        r.notifier.notify();
    }
}

/// Whether a graceful shutdown has started.
pub fn shutdown_requested() -> bool {
    SHUTDOWN.load(Ordering::Acquire)
}

/// When the graceful shutdown started, if it has.
pub fn shutdown_began() -> Option<Instant> {
    if shutdown_requested() { SHUTDOWN_BEGAN.get().copied() } else { None }
}

/// Completes once a graceful shutdown starts.
pub fn wait_shutdown() -> WaitShutdown {
    WaitShutdown(None)
}

/// What `next` gives, or `None` once a graceful shutdown starts: for loops that take new work.
/// What is there already comes first: a connection that the kernel gave us must not be dropped.
pub async fn until_shutdown<T>(mut next: Pin<&mut impl Future<Output = T>>) -> Option<T> {
    let mut stop = std::pin::pin!(wait_shutdown());
    std::future::poll_fn(|cx| {
        if let Poll::Ready(v) = next.as_mut().poll(cx) {
            return Poll::Ready(Some(v));
        }
        stop.as_mut().poll(cx).map(|()| None)
    })
    .await
}

/// See [`wait_shutdown`]. An accept loop makes one for every connection it accepts, so it leaves
/// nothing behind when it is dropped.
pub struct WaitShutdown(Option<u64>);

impl Future for WaitShutdown {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if shutdown_requested() {
            return Poll::Ready(());
        }
        SHUTDOWN_WAITERS.with_borrow_mut(|(last, waiters)| {
            let number = *self.0.get_or_insert_with(|| {
                *last += 1;
                *last
            });
            match waiters.iter_mut().find(|(n, _)| *n == number) {
                Some((_, waker)) => waker.clone_from(cx.waker()),
                None => waiters.push((number, cx.waker().clone())),
            }
        });
        Poll::Pending
    }
}

impl Drop for WaitShutdown {
    fn drop(&mut self) {
        let Some(number) = self.0 else { return };
        // The thread may be on its way out, and the list gone with it.
        let _ = SHUTDOWN_WAITERS.try_with(|w| w.borrow_mut().1.retain(|(n, _)| *n != number));
    }
}

thread_local! {
    /// Who waits in [`wait_shutdown`] on this thread (a few accept loops), and the last number
    /// that was given to one.
    static SHUTDOWN_WAITERS: RefCell<(u64, Vec<(u64, Waker)>)> = const { RefCell::new((0, Vec::new())) };
    /// Tasks on this thread that panicked and were dropped (see `run_task`).
    static PANICKED: Cell<u64> = const { Cell::new(0) };
    static CURRENT: RefCell<Option<Rc<Inner>>> = const { RefCell::new(None) };
    /// Address of the current runtime's `Remote`, for the same-thread wake fast path.
    static CURRENT_REMOTE: Cell<usize> = const { Cell::new(0) };
}

/// Runs `f` with the current thread's runtime. Panics outside `block_on`.
pub(crate) fn with<R>(f: impl FnOnce(&Inner) -> R) -> R {
    let rc = CURRENT.with(|c| c.borrow().clone()).expect("not inside uniproxy_rt::block_on");
    f(&rc)
}

pub(crate) fn try_with<R>(f: impl FnOnce(&Inner) -> R) -> Option<R> {
    let rc = CURRENT.with(|c| c.borrow().clone())?;
    Some(f(&rc))
}

struct TaskWaker {
    id: TaskId,
    remote: Arc<Remote>,
}

impl Wake for TaskWaker {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        let mine = Arc::as_ptr(&self.remote) as usize;
        if CURRENT_REMOTE.with(|c| c.get()) == mine {
            // Same thread: straight into the local run queue, no lock, no syscall.
            let id = self.id;
            try_with(|cx| schedule_local(cx, id));
        } else {
            self.remote.push(self.id);
        }
    }
}

fn schedule_local(cx: &Inner, id: TaskId) {
    if id == MAIN {
        cx.main_woken.set(true);
    } else if let Some(task) = cx.tasks.borrow_mut().get(id)
        && !std::mem::replace(&mut task.queued, true)
    {
        if cost::is_on() {
            task.meter.get_or_insert_default().woken = Some(Instant::now());
        }
        cx.run_queue.borrow_mut().push_back(id);
    }
}

fn waker_for(remote: &Arc<Remote>, id: TaskId) -> Waker {
    Waker::from(Arc::new(TaskWaker { id, remote: remote.clone() }))
}

/// Handle to a spawned task. Dropping it does not cancel the task.
#[derive(Debug)]
pub struct JoinHandle {
    id: TaskId,
}

impl JoinHandle {
    /// Cancels the task: its future is dropped (right away, or as soon as it yields if
    /// it is the task currently running).
    pub fn abort(&self) {
        with(|cx| {
            let (removed, meter) = {
                let mut tasks = cx.tasks.borrow_mut();
                match tasks.get(self.id).map(|e| (&mut e.slot, &mut e.meter)) {
                    None | Some((Slot::Free, _)) => (None, None),
                    Some((Slot::Running { aborted }, _)) => {
                        *aborted = true;
                        (None, None)
                    }
                    Some((Slot::Idle(..), meter)) => {
                        let meter = meter.take();
                        (tasks.release(self.id), meter)
                    }
                }
            };
            // Drop the future with no borrows held: its destructor may touch the runtime, and ask
            // what the task has cost.
            if meter.is_none() {
                return discard(|| drop(removed));
            }
            let runs = cx.meter.replace(meter);
            discard(|| drop(removed));
            cx.meter.replace(runs);
        });
    }
}

/// Spawns a task on the current thread's runtime. Panics outside `block_on`.
pub fn spawn<F: Future<Output = ()> + 'static>(f: F) -> JoinHandle {
    // Straight into its box: a future of some kilobytes would be copied at every step on the way.
    enter(Box::pin(f))
}

fn enter(f: BoxFuture) -> JoinHandle {
    with(|cx| {
        let mut tasks = cx.tasks.borrow_mut();
        let slot = match tasks.free.pop() {
            Some(s) => s,
            None => {
                tasks.slots.push(Entry { gen_: 0, slot: Slot::Free, queued: false, meter: None });
                (tasks.slots.len() - 1) as u32
            }
        };
        let entry = &mut tasks.slots[slot as usize];
        let id = (u64::from(entry.gen_) << 32) | u64::from(slot);
        entry.slot = Slot::Idle(f, waker_for(&cx.remote, id));
        entry.queued = true;
        entry.meter = cost::is_on().then(Box::<Meter>::default);
        entry.meter.iter_mut().for_each(|meter| meter.woken = Some(Instant::now()));
        drop(tasks);
        cx.run_queue.borrow_mut().push_back(id);
        JoinHandle { id }
    })
}

/// The current thread's buffer pool (20 KiB buffers).
pub fn buf_pool() -> BufPool {
    with(|cx| cx.pool.clone())
}

/// An 80 KiB buffer for a body that comes faster than an ordinary buffer takes it. `None`: this
/// thread has given out as many as it may.
pub fn large_buf() -> Option<uniproxy_buf::Buf> {
    with(|cx| (cx.large_pool.handed_out() < LARGE_BUF_MOST).then(|| cx.large_pool.get()))
}

/// One direction of a tunnel between sockets of this thread.
pub fn flow() -> uniproxy_io::flow::Flow {
    with(|cx| uniproxy_io::flow::Flow::new(cx.pool.clone(), (cx.large_pool.clone(), LARGE_BUF_MOST), cx.now.get()))
}

/// How many spawned tasks on this thread panicked (and were dropped, or [begun
/// anew](crate::keep_running), instead of taking the thread down). For diagnostics and metrics.
pub fn panicked_tasks() -> u64 {
    PANICKED.with(Cell::get)
}

/// Drops what a task had. A destructor with a bug ends as a task with a bug does: nothing else ends with it.
pub(crate) fn discard(drops: impl FnOnce()) {
    if std::panic::catch_unwind(std::panic::AssertUnwindSafe(drops)).is_err() {
        count_panic();
    }
}

pub(crate) fn count_panic() {
    PANICKED.with(|c| c.set(c.get() + 1));
}

/// The current thread's pool of small (2 KiB) buffers, for message heads.
pub fn small_buf_pool() -> BufPool {
    with(|cx| cx.small_pool.clone())
}

/// Loop time, refreshed once per event-loop iteration (cheap; may lag by one iteration).
/// Like [`now`], or `None` outside a runtime thread.
pub fn try_now() -> Option<Instant> {
    try_with(|inner| inner.now.get())
}

pub fn now() -> Instant {
    with(|cx| cx.now.get())
}

/// How long the loop of this thread has slept since it began.
pub(crate) fn slept() -> Duration {
    with(|cx| cx.slept.get())
}

/// What the loop of this thread has done, and what it has to do.
pub(crate) fn work_here() -> crate::figures::Work {
    with(|cx| {
        let (turns, ran) = cx.turns.get();
        let tasks = cx.tasks.borrow();
        let [pipes_used, pipes_free] = cx.pipes.borrow().counts();
        crate::figures::Work { turns, ran, tasks: tasks.slots.len() - tasks.free.len(), ready: cx.run_queue.borrow().len(), pipes_used, pipes_free }
    })
}

fn run_task(cx: &Inner, id: TaskId) {
    let (mut fut, waker) = {
        let mut tasks = cx.tasks.borrow_mut();
        let Some(task) = tasks.get(id) else { return }; // it is over
        task.queued = false;
        if cost::is_on() {
            let mut meter = task.meter.take().unwrap_or_default();
            meter.starts();
            cx.meter.replace(Some(meter));
        }
        match std::mem::replace(&mut task.slot, Slot::Running { aborted: false }) {
            Slot::Idle(f, w) => (f, w),
            other => {
                task.slot = other;
                return;
            }
        }
    };
    cx.at_once.set(AT_ONCE);
    cx.running.set((id, waker.data()));
    // A panic in one task (a bug while handling one request) must not take down the
    // thread and every other connection on it: the task is dropped and the loop goes on.
    let polled = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        fut.as_mut().poll(&mut Context::from_waker(&waker)).is_ready()
    }));
    cx.running.set((MAIN, std::ptr::null()));
    let done = match polled {
        Ok(ready) => ready,
        Err(_) => {
            count_panic();
            true
        }
    };
    let mut tasks = cx.tasks.borrow_mut();
    match tasks.get(id) {
        Some(task) if !done && !matches!(task.slot, Slot::Running { aborted: true }) => {
            if cost::is_on()
                && let Some(mut meter) = cx.meter.take()
            {
                meter.stops();
                // (It may have been woken while it ran.)
                meter.woken = task.meter.take().and_then(|m| m.woken);
                task.meter = Some(meter);
            }
            task.slot = Slot::Idle(fut, waker);
        }
        _ => {
            tasks.release(id);
            drop(tasks);
            // As in `abort`: with no borrow held, and the task still tells what it has cost.
            discard(|| drop(fut));
            if cost::is_on() {
                cx.meter.take();
            }
        }
    }
}

/// Runs `f` to completion on the current thread, driving I/O, timers and spawned tasks.
/// Spawned tasks still pending when `f` finishes are dropped.
pub fn block_on<F: Future>(f: F) -> F::Output {
    assert!(CURRENT.with(|c| c.borrow().is_none()), "nested uniproxy_rt::block_on");
    let driver = Driver::new().expect("create I/O driver");
    let remote = Arc::new(Remote {
        queue: Mutex::new(Vec::new()),
        has_work: AtomicBool::new(false),
        notifier: driver.notifier(),
        alive: AtomicBool::new(true),
    });
    let inner = Rc::new(Inner {
        driver: RefCell::new(driver),
        ops: RefCell::default(),
        batch: Cell::new(false),
        at_once: Cell::new(AT_ONCE),
        timers: RefCell::new(Timers::default()),
        now: Cell::new(Instant::now()),
        slept: Cell::default(),
        turns: Cell::default(),
        pool: BufPool::new(BUF_SIZE, BUF_CACHE),
        small_pool: BufPool::new(SMALL_BUF_SIZE, SMALL_BUF_CACHE),
        large_pool: BufPool::new(LARGE_BUF_SIZE, LARGE_BUF_CACHE),
        pipes: RefCell::default(),
        tasks: RefCell::new(Tasks { slots: Vec::new(), free: Vec::new() }),
        run_queue: RefCell::new(VecDeque::new()),
        running: Cell::new((MAIN, std::ptr::null())),
        meter: RefCell::default(),
        main_woken: Cell::new(true),
        after_events: RefCell::default(),
        remote: remote.clone(),
    });
    CURRENT.with(|c| *c.borrow_mut() = Some(inner.clone()));
    CURRENT_REMOTE.with(|c| c.set(Arc::as_ptr(&remote) as usize));
    {
        let mut loops = LOOPS.lock().unwrap_or_else(|p| p.into_inner());
        loops.retain(|w| w.strong_count() > 0);
        loops.push(Arc::downgrade(&remote));
    }
    let _guard = ExitGuard { remote: remote.clone() };

    let main_waker = waker_for(&remote, MAIN);
    let mut main = std::pin::pin!(f);
    let mut completions: Vec<Completion> = Vec::new();
    loop {
        inner.at_once.set(AT_ONCE);
        if inner.main_woken.replace(false)
            && let Poll::Ready(v) = main.as_mut().poll(&mut Context::from_waker(&main_waker))
        {
            return v;
        }

        if remote.has_work.swap(false, Ordering::AcqRel) {
            let ids = std::mem::take(&mut *remote.queue.lock().unwrap());
            for id in ids {
                schedule_local(&inner, id);
            }
        }

        inner.batch.set(inner.run_queue.borrow().len() > FEW);
        let (turns, mut ran) = inner.turns.get();
        for _ in 0..BUDGET {
            let Some(id) = inner.run_queue.borrow_mut().pop_front() else { break };
            run_task(&inner, id);
            ran += 1;
        }
        inner.turns.set((turns + 1, ran));

        let busy = inner.main_woken.get()
            || !inner.run_queue.borrow().is_empty()
            || !inner.after_events.borrow().is_empty()
            || remote.has_work.load(Ordering::Acquire);
        let sleeps = (!busy).then(Instant::now);
        let timeout = match sleeps {
            None => Some(Duration::ZERO),
            Some(from) => inner.timers.borrow_mut().next_deadline().map(|d| d.saturating_duration_since(from)),
        };
        inner.driver.borrow_mut().poll(timeout, &mut completions).expect("I/O driver poll");
        let waited = inner.after_events.take();
        dispatch(&inner, &mut completions);
        // (Behind the tasks that these events have woken.)
        waited.into_iter().for_each(Waker::wake);

        let now = Instant::now();
        inner.now.set(now);
        if let Some(from) = sleeps {
            inner.slept.set(inner.slept.get() + now.saturating_duration_since(from));
        }
        let expired = inner.timers.borrow_mut().expire(now);
        for who in expired {
            who.wake(&inner);
        }
        if shutdown_requested() {
            let waiters = SHUTDOWN_WAITERS.with(|w| std::mem::take(&mut w.borrow_mut().1));
            for (_, w) in waiters {
                w.wake();
            }
        }
    }
}

fn dispatch(cx: &Inner, completions: &mut Vec<Completion>) {
    for c in completions.drain(..) {
        let who = match c.op {
            Op::Wake(waker) => Some(Who::Other(waker)),
            op => cx.ops.borrow_mut().finish(c.token, op),
        };
        if let Some(who) = who {
            who.wake(cx);
        }
    }
}

/// How often tasks that were spawned by the destructors of others are dropped at the end.
const DROP_ROUNDS: usize = 16;

/// Tears the runtime down even if `block_on` unwinds.
struct ExitGuard {
    remote: Arc<Remote>,
}

impl Drop for ExitGuard {
    fn drop(&mut self) {
        self.remote.alive.store(false, Ordering::Release);
        // Drop leftover tasks while the runtime is still current: their destructors
        // cancel ops and deregister sockets through it. No borrow is held meanwhile. A destructor
        // may even spawn a task (to say goodbye to a peer), which never runs and goes as well.
        for _ in 0..DROP_ROUNDS {
            let left = try_with(|cx| std::mem::take(&mut *cx.tasks.borrow_mut())).unwrap_or_default();
            if left.slots.is_empty() {
                break;
            }
        }
        CURRENT.with(|c| c.borrow_mut().take());
        CURRENT_REMOTE.with(|c| c.set(0));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A place that waits for the next task holds nothing of the last one.
    #[test]
    fn nothing_is_left_of_a_task_that_is_over() {
        cost::measure_tasks();
        block_on(async {
            spawn(async {});
            let waits = spawn(std::future::pending());
            spawn(async { panic!("a bug") });
            crate::sleep(Duration::from_millis(1)).await;
            waits.abort();
            with(|cx| {
                assert!(cx.meter.borrow().is_none());
                let tasks = cx.tasks.borrow();
                assert_eq!((tasks.slots.len(), tasks.free.len()), (3, 3));
                assert!(tasks.slots.iter().all(|e| e.meter.is_none() && matches!(e.slot, Slot::Free)));
            });
        });
    }

    /// A connection says goodbye in a task of its own when it is dropped, also at the very end.
    #[test]
    fn a_task_spawned_by_a_destructor_at_the_end_is_dropped_too() {
        struct Goodbye(Rc<Cell<u32>>, u32);
        impl Drop for Goodbye {
            fn drop(&mut self) {
                self.0.set(self.0.get() + 1);
                if self.1 > 0 {
                    let next = Goodbye(self.0.clone(), self.1 - 1);
                    spawn(async move {
                        let _next = next;
                        std::future::pending::<()>().await;
                    });
                }
            }
        }
        let said = Rc::new(Cell::new(0));
        let first = Goodbye(said.clone(), 3);
        block_on(async move {
            spawn(async {}); // leaves a free slot behind
            crate::sleep(Duration::from_millis(1)).await;
            spawn(async move {
                let _first = first;
                std::future::pending::<()>().await;
            });
            crate::sleep(Duration::from_millis(1)).await;
        });
        assert_eq!(said.get(), 4);
    }

    /// An accept loop asks for the shutdown once for every connection, for as long as the proxy
    /// runs.
    #[test]
    fn those_who_no_longer_wait_for_the_shutdown_are_forgotten() {
        let waiting = || SHUTDOWN_WAITERS.with(|w| w.borrow().1.len());
        block_on(async {
            let mut kept = Box::pin(wait_shutdown());
            for _ in 0..100 {
                let turn = crate::time::timeout(Duration::from_micros(10), wait_shutdown());
                assert!(turn.await.is_err());
                let once = std::future::poll_fn(|cx| Poll::Ready(kept.as_mut().poll(cx).is_pending()));
                assert!(once.await);
            }
            assert_eq!(waiting(), 1);
            drop(kept);
            assert_eq!(waiting(), 0);
        });
    }
}
