//! How many connections are taken from the clients: each frontend has its own limit and can be
//! closed (`disable frontend`, `set maxconn frontend`), and all of them share the limits of the
//! process (`limits.max_connections`, `set maxconn global`, `set rate-limit connections global`).
//!
//! An accept loop takes a connection from the kernel, then waits for a [`place`](Gate::enter)
//! for it. The client cannot tell this from waiting in the kernel's queue, where all those
//! behind it wait. In this order a place is never held for a client who has not come.
//!
//! The limits are exact, however many threads there are. A loop that waits is woken when there
//! is a place, so neither an idle proxy nor a full one spends anything on it.

use std::collections::VecDeque;
use std::future::{Future, poll_fn};
use std::pin::pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering, fence};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Poll, Waker};
use std::time::{Duration, Instant};

use uniproxy_rt::{self as rt, overload};
use uniproxy_stick::FreqCounter;

/// What all frontends share.
pub struct Global {
    most: AtomicU32,
    /// `limits.max_connections`: `set maxconn global` may not go above it.
    configured: u32,
    open: AtomicUsize,
    /// The most connections in a second. Zero: no limit.
    most_per_second: AtomicU32,
    accepted: FreqCounter,
    began: Instant,
    line: Line,
}

impl Global {
    pub fn new(max_connections: u32) -> Arc<Global> {
        Arc::new(Global {
            most: AtomicU32::new(max_connections),
            configured: max_connections,
            open: AtomicUsize::new(0),
            most_per_second: AtomicU32::new(0),
            accepted: FreqCounter::new(Duration::from_secs(1)),
            began: Instant::now(),
            line: Line::default(),
        })
    }

    pub fn max_connections(&self) -> u32 {
        self.most.load(Ordering::Relaxed)
    }

    /// Zero restores the limit of the configuration. Refuses what is above it.
    pub fn set_max_connections(&self, most: u32) -> Result<(), TooMany> {
        if most > self.configured {
            return Err(TooMany);
        }
        self.most.store(if most == 0 { self.configured } else { most }, Ordering::Relaxed);
        self.line.wake_all();
        Ok(())
    }

    pub fn set_max_per_second(&self, most: u32) {
        self.most_per_second.store(most, Ordering::Relaxed);
        self.line.wake_all();
    }

    /// Connections open now, through all frontends.
    pub fn open(&self) -> usize {
        self.open.load(Ordering::Acquire)
    }

    fn has_room(&self) -> bool {
        self.open.load(Ordering::Relaxed) < self.max_connections() as usize
    }

    fn now_ms(&self) -> u64 {
        rt::now().saturating_duration_since(self.began).as_millis() as u64
    }

    /// How long until one more connection stays within the rate.
    fn too_soon_by(&self) -> Duration {
        let most = u64::from(self.most_per_second.load(Ordering::Relaxed));
        if most == 0 {
            return Duration::ZERO;
        }
        // The counter's total has 1000 for each connection of the last second.
        Duration::from_millis(self.accepted.ms_until_total_at_most(self.now_ms(), (most - 1) * 1000))
    }
}

/// `set maxconn global` above the limit of the configuration.
#[derive(Debug, PartialEq, Eq)]
pub struct TooMany;

/// One frontend.
pub struct Gate {
    name: String,
    enabled: AtomicBool,
    most: AtomicU32,
    open: AtomicUsize,
    global: Arc<Global>,
}

/// Why there is no place.
enum No {
    /// Until somebody leaves, or the limits change.
    Room,
    /// Until this much later.
    Yet(Duration),
}

impl Gate {
    pub fn new(name: impl Into<String>, max_connections: u32, global: Arc<Global>) -> Arc<Gate> {
        Arc::new(Gate {
            name: name.into(),
            enabled: AtomicBool::new(true),
            most: AtomicU32::new(max_connections),
            open: AtomicUsize::new(0),
            global,
        })
    }

    /// As in the statistics.
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn global(&self) -> &Arc<Global> {
        &self.global
    }

    pub fn enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    /// A disabled frontend keeps its connections and takes no new ones.
    pub fn set_enabled(&self, on: bool) {
        self.enabled.store(on, Ordering::Relaxed);
        self.global.line.wake_all();
    }

    pub fn max_connections(&self) -> u32 {
        self.most.load(Ordering::Relaxed)
    }

    pub fn set_max_connections(&self, most: u32) {
        self.most.store(most, Ordering::Relaxed);
        self.global.line.wake_all();
    }

    /// Connections open now, through this frontend.
    pub fn open(&self) -> usize {
        self.open.load(Ordering::Acquire)
    }

    fn has_room(&self) -> bool {
        self.enabled() && self.open.load(Ordering::Relaxed) < self.max_connections() as usize
    }

    /// A place for a connection that was accepted. Waits for it while the frontend is disabled or
    /// full, while the process is full or overloaded, and while connections come too fast. A
    /// graceful shutdown ends the wait: what was accepted is served, past any limit.
    pub async fn enter(self: &Arc<Self>) -> Open {
        while overload::level() == overload::Level::Overload && !rt::shutdown_requested() {
            rt::sleep(Duration::from_millis(10)).await;
        }
        match self.take() {
            Ok(place) => place,
            Err(_) => self.wait().await,
        }
    }

    #[cold]
    async fn wait(self: &Arc<Self>) -> Open {
        let place = Waiting { gate: self, number: self.global.line.numbers.fetch_add(1, Ordering::Relaxed) };
        loop {
            let mut stop = pin!(rt::wait_shutdown());
            let taken = poll_fn(|cx| {
                if stop.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Ok(self.take_anyway()));
                }
                // First in line, then to look: whoever leaves from now on sees that we wait.
                self.global.line.join(place.number, self, cx.waker());
                match self.take() {
                    Ok(open) => Poll::Ready(Ok(open)),
                    Err(No::Room) => Poll::Pending,
                    Err(No::Yet(after)) => Poll::Ready(Err(after)),
                }
            })
            .await;
            match taken {
                Ok(open) => return open,
                // In short steps, because the limit may be lifted meanwhile.
                Err(after) => _ = rt::timeout(after.min(Duration::from_millis(100)), rt::wait_shutdown()).await,
            }
        }
    }

    fn take(self: &Arc<Self>) -> Result<Open, No> {
        if !self.enabled() {
            return Err(No::Room);
        }
        let after = self.global.too_soon_by();
        if !after.is_zero() {
            return Err(No::Yet(after));
        }
        if !add_below(&self.open, self.max_connections()) {
            return Err(No::Room);
        }
        if !add_below(&self.global.open, self.global.max_connections()) {
            self.open.fetch_sub(1, Ordering::AcqRel);
            // Another loop of this frontend may have seen it full just now.
            self.global.line.wake_next(&self.global);
            return Err(No::Room);
        }
        if self.global.most_per_second.load(Ordering::Relaxed) > 0 {
            self.global.accepted.add(self.global.now_ms(), 1);
        }
        Ok(Open(self.clone()))
    }

    fn take_anyway(self: &Arc<Self>) -> Open {
        self.open.fetch_add(1, Ordering::AcqRel);
        self.global.open.fetch_add(1, Ordering::AcqRel);
        Open(self.clone())
    }
}

fn add_below(count: &AtomicUsize, most: u32) -> bool {
    let mut now = count.load(Ordering::Relaxed);
    while now < most as usize {
        match count.compare_exchange_weak(now, now + 1, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => return true,
            Err(changed) => now = changed,
        }
    }
    false
}

impl std::fmt::Debug for Gate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Gate({})", self.name)
    }
}

/// The place of an open connection, until dropped (also when its task panics).
pub struct Open(Arc<Gate>);

impl Drop for Open {
    fn drop(&mut self) {
        let global = &self.0.global;
        self.0.open.fetch_sub(1, Ordering::AcqRel);
        global.open.fetch_sub(1, Ordering::AcqRel);
        global.line.wake_next(global);
    }
}

/// The accept loops that wait, of all frontends, those who came first in front. While nobody
/// waits it costs the end of a connection one atomic load.
#[derive(Default)]
struct Line {
    len: AtomicUsize,
    waiting: Mutex<VecDeque<(u64, Arc<Gate>, Waker)>>,
    numbers: AtomicU64,
}

impl Line {
    fn lock(&self) -> MutexGuard<'_, VecDeque<(u64, Arc<Gate>, Waker)>> {
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Joins the line, or gets the same place in it again after being woken for nothing.
    fn join(&self, number: u64, gate: &Arc<Gate>, waker: &Waker) {
        let mut line = self.lock();
        match line.binary_search_by_key(&number, |(n, ..)| *n) {
            Ok(at) => line[at].2.clone_from(waker),
            Err(at) => line.insert(at, (number, gate.clone(), waker.clone())),
        }
        self.len.store(line.len(), Ordering::Relaxed);
        fence(Ordering::SeqCst);
    }

    /// Wakes the first one that can have a place now.
    fn wake_next(&self, global: &Global) {
        fence(Ordering::SeqCst);
        if self.len.load(Ordering::Relaxed) == 0 {
            return;
        }
        let mut line = self.lock();
        let next = line.iter().position(|(_, gate, _)| gate.has_room()).filter(|_| global.has_room());
        let woken = next.and_then(|at| line.remove(at));
        self.len.store(line.len(), Ordering::Relaxed);
        drop(line);
        if let Some((.., waker)) = woken {
            waker.wake();
        }
    }

    /// The limits have changed.
    fn wake_all(&self) {
        fence(Ordering::SeqCst);
        let all = {
            let mut line = self.lock();
            self.len.store(0, Ordering::Relaxed);
            std::mem::take(&mut *line)
        };
        for (.., waker) in all {
            waker.wake();
        }
    }
}

/// A loop in line, until dropped.
struct Waiting<'a> {
    gate: &'a Gate,
    number: u64,
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        let line = &self.gate.global.line;
        let mut waiting = line.lock();
        let at = waiting.binary_search_by_key(&self.number, |(n, ..)| *n);
        if let Ok(at) = at {
            waiting.remove(at);
            line.len.store(waiting.len(), Ordering::Relaxed);
        }
        drop(waiting);
        // Woken for a place, and gone without it: it is the next one's.
        if at.is_err() {
            line.wake_next(&self.gate.global);
        }
    }
}
