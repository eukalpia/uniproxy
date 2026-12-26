//! How many connections are taken from the clients: each frontend has its own limit and can be
//! closed (`disable frontend`, `set maxconn frontend`), and all of them share the limits of the
//! process (`limits.max_connections`, `limits.max_tls_connections`, how many come in a second, and
//! what `set maxconn global` and `set rate-limit` make of them).
//!
//! An accept loop takes a connection from the kernel, then waits for a [`place`](Gate::enter)
//! for it. The client cannot tell this from waiting in the kernel's queue, where all those
//! behind it wait. In this order a place is never held for a client who has not come.
//!
//! The limits are exact, however many threads there are. A loop that waits is woken when there
//! is a place. When all places are taken, those connections that only rest make room, the oldest
//! first ([`sessions::make_room`]): whoever opens connections and says nothing on them does not
//! keep the others out.

use std::collections::VecDeque;
use std::future::{Future, poll_fn};
use std::pin::pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering, fence};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Poll, Waker};
use std::time::{Duration, Instant};

use uniproxy_config::model::Limits;
use uniproxy_rt::{self as rt, Parting, overload};
use uniproxy_stick::FreqCounter;

use crate::sessions;

/// At most so many in a second. Zero: no limit, and nothing is counted.
struct Rate {
    most: AtomicU64,
    came: FreqCounter,
}

impl Rate {
    fn new(most: u64) -> Rate {
        Rate { most: AtomicU64::new(most), came: FreqCounter::new(Duration::from_secs(1)) }
    }

    fn most(&self) -> u64 {
        self.most.load(Ordering::Relaxed)
    }

    /// How long until one more stays within the limit.
    fn too_soon_by(&self, now_ms: impl Fn() -> u64) -> Duration {
        match self.most() {
            0 => Duration::ZERO,
            // The counter's total has 1000 for each one of the last second.
            most => Duration::from_millis(self.came.ms_until_total_at_most(now_ms(), (most - 1).saturating_mul(1000))),
        }
    }

    fn count(&self, now_ms: impl Fn() -> u64, n: u64) {
        if self.most() > 0 {
            self.came.add(now_ms(), n);
        }
    }
}

/// What comes too fast (`set rate-limit <what> global`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fast {
    /// All that is accepted.
    Connections,
    /// Those that the `connection` rules let in.
    Sessions,
    /// Those that begin with a TLS handshake.
    Tls,
    /// Bytes of responses that are given to be compressed.
    Compressed,
}

/// What all frontends share.
pub struct Global {
    most: AtomicU32,
    /// `limits.max_connections`: `set maxconn global` may not go above it.
    configured: u32,
    open: AtomicUsize,
    /// `limits.max_tls_connections`
    most_tls: u32,
    open_tls: AtomicUsize,
    connections: Rate,
    sessions: Rate,
    tls: Rate,
    compressed: Rate,
    began: Instant,
    line: Line,
    /// How often a client came while all places of the process were taken.
    was_full: AtomicU64,
    /// Connections that were ended to make room.
    evicted: AtomicU64,
}

impl Global {
    /// No limits but the number of connections.
    pub fn new(max_connections: u32) -> Arc<Global> {
        Global::of(&Limits { max_connections, ..Limits::default() })
    }

    pub fn of(l: &Limits) -> Arc<Global> {
        Arc::new(Global {
            most: AtomicU32::new(l.max_connections),
            configured: l.max_connections,
            open: AtomicUsize::new(0),
            most_tls: l.max_tls_connections.unwrap_or(u32::MAX),
            open_tls: AtomicUsize::new(0),
            connections: Rate::new(l.max_connections_per_second.into()),
            sessions: Rate::new(l.max_sessions_per_second.into()),
            tls: Rate::new(l.max_tls_per_second.into()),
            compressed: Rate::new(l.max_compression_rate.map_or(0, |b| b.0)),
            began: Instant::now(),
            line: Line::default(),
            was_full: AtomicU64::new(0),
            evicted: AtomicU64::new(0),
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

    fn rate(&self, what: Fast) -> &Rate {
        match what {
            Fast::Connections => &self.connections,
            Fast::Sessions => &self.sessions,
            Fast::Tls => &self.tls,
            Fast::Compressed => &self.compressed,
        }
    }

    /// Zero: no limit.
    pub fn max_per_second(&self, what: Fast) -> u64 {
        self.rate(what).most()
    }

    pub fn set_max_per_second(&self, what: Fast, most: u64) {
        self.rate(what).most.store(most, Ordering::Relaxed);
        self.line.wake_all();
    }

    /// Whether one more response may be compressed: the rate is not reached.
    pub fn may_compress(&self) -> bool {
        self.compressed.too_soon_by(|| self.now_ms()).is_zero()
    }

    /// So many bytes were given to be compressed.
    pub fn compressed(&self, bytes: usize) {
        self.compressed.count(|| self.now_ms(), bytes as u64);
    }

    /// Connections open now, through all frontends.
    pub fn open(&self) -> usize {
        self.open.load(Ordering::Acquire)
    }

    /// `limits.max_tls_connections`, if there is such a limit.
    pub fn max_tls_connections(&self) -> Option<u32> {
        Some(self.most_tls).filter(|&n| n != u32::MAX)
    }

    /// Connections of clients that speak TLS, open now.
    pub fn open_tls(&self) -> usize {
        self.open_tls.load(Ordering::Acquire)
    }

    /// How many clients had to wait because all places of the process were taken.
    pub fn was_full(&self) -> u64 {
        self.was_full.load(Ordering::Relaxed)
    }

    /// How many connections that rested have been ended because all places were taken.
    pub fn evicted(&self) -> u64 {
        self.evicted.load(Ordering::Relaxed)
    }

    pub(crate) fn evicts(&self) {
        self.evicted.fetch_add(1, Ordering::Relaxed);
    }

    fn has_room(&self) -> bool {
        self.open.load(Ordering::Relaxed) < self.max_connections() as usize
    }

    fn has_room_for_tls(&self) -> bool {
        self.open_tls.load(Ordering::Relaxed) < self.most_tls as usize
    }

    fn now_ms(&self) -> u64 {
        rt::now().saturating_duration_since(self.began).as_millis() as u64
    }
}

/// `set maxconn global` above the limit of the configuration.
#[derive(Debug, PartialEq, Eq)]
pub struct TooMany;

/// What a frontend is to begin with.
#[derive(Debug, Clone, Copy)]
pub struct Frontend {
    pub max_connections: u32,
    /// Zero: no limit.
    pub max_per_second: u32,
    /// Its clients speak TLS.
    pub tls: bool,
}

/// One frontend.
pub struct Gate {
    name: String,
    enabled: AtomicBool,
    /// For good.
    shut: AtomicBool,
    listeners: Mutex<Vec<rt::CloseHandle>>,
    most: AtomicU32,
    open: AtomicUsize,
    /// `max_connections_per_second` of the listener: of those that the rules let in.
    rate: Rate,
    tls: bool,
    global: Arc<Global>,
}

/// Which places are all taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Full {
    /// Those of the frontend.
    Frontend,
    /// Those of the process for clients that speak TLS.
    Tls,
    /// Those of the process.
    Process,
}

/// Why there is no place.
enum No {
    /// The frontend is disabled.
    Closed,
    /// Until somebody leaves, or the limits change.
    Room(Full),
    /// Until this much later.
    Yet(Duration),
}

impl Gate {
    pub fn new(name: impl Into<String>, max_connections: u32, global: Arc<Global>) -> Arc<Gate> {
        Gate::of(name, Frontend { max_connections, max_per_second: 0, tls: false }, global)
    }

    pub fn of(name: impl Into<String>, f: Frontend, global: Arc<Global>) -> Arc<Gate> {
        Arc::new(Gate {
            name: name.into(),
            enabled: AtomicBool::new(true),
            shut: AtomicBool::new(false),
            listeners: Mutex::new(Vec::new()),
            most: AtomicU32::new(f.max_connections),
            open: AtomicUsize::new(0),
            rate: Rate::new(f.max_per_second.into()),
            tls: f.tls,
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
        self.enabled.store(on && !self.is_shut(), Ordering::Relaxed);
        self.global.line.wake_all();
    }

    /// One of its listeners, which [`Gate::shut`] closes.
    pub fn attach(&self, listener: rt::CloseHandle) {
        self.listeners.lock().unwrap_or_else(PoisonError::into_inner).push(listener);
    }

    /// Closes the frontend for good (`shutdown frontend`): its ports are free soon, and it cannot be
    /// enabled any more. The connections stay, and those that wait for a place get one, for a
    /// listener closes only when its accept loops are done with them.
    pub fn shut(&self) {
        self.shut.store(true, Ordering::Release);
        self.set_enabled(false);
        let listeners = std::mem::take(&mut *self.listeners.lock().unwrap_or_else(PoisonError::into_inner));
        listeners.iter().for_each(rt::CloseHandle::close);
    }

    pub fn is_shut(&self) -> bool {
        self.shut.load(Ordering::Acquire)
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

    /// The most in a second, of those that the rules let in. Zero: no limit.
    pub fn max_per_second(&self) -> u64 {
        self.rate.most()
    }

    pub(crate) fn is_tls(&self) -> bool {
        self.tls
    }

    fn has_room(&self) -> bool {
        self.enabled()
            && self.open.load(Ordering::Relaxed) < self.max_connections() as usize
            && (!self.tls || self.global.has_room_for_tls())
    }

    /// A place for a connection that was accepted. Waits for it while the frontend is disabled or
    /// full, while the process is full or overloaded, and while connections come too fast. A
    /// graceful shutdown ends the wait: what was accepted is served, past any limit.
    pub async fn enter(self: &Arc<Self>) -> Open {
        self.greet().await;
        self.place_anyway().await
    }

    /// [`enter`](Gate::enter) for those that `welcome` lets in: the others get no place, nor
    /// wait for one, and `welcome` says how they are turned away.
    pub async fn enter_if(self: &Arc<Self>, welcome: impl FnOnce() -> Result<(), Parting>) -> Result<Open, Parting> {
        self.greet().await;
        ask(welcome)?;
        Ok(self.place_anyway().await)
    }

    /// [`enter_if`](Gate::enter_if) for a client that another frontend gives on to this one, with the place that it
    /// has there. It keeps that until it has one here, and to the process it is one connection all the time: so it
    /// waits for this frontend only. `None`: this one is closed for good.
    pub async fn enter_from(self: &Arc<Self>, has: Open, welcome: impl FnOnce() -> Result<(), Parting>) -> Result<Option<Open>, Parting> {
        if self.is_shut() {
            return Ok(None);
        }
        ask(welcome)?;
        Ok(self.place(&mut Some(has)).await)
    }

    /// A place at once, or none: for datagrams, whose senders do not wait. Nobody is asked to make room.
    pub fn try_enter(self: &Arc<Self>) -> Option<Open> {
        self.take(&mut None).ok()
    }

    /// A place for somebody in whose favour another one is about to go: until then there may be `ahead` more than the
    /// limit.
    pub fn enter_ahead(self: &Arc<Self>, ahead: u32) -> Option<Open> {
        let may = self.enabled() && self.open() < self.max_connections().saturating_add(ahead) as usize;
        may.then(|| self.take_anyway())
    }

    /// Everybody who comes costs something, also those who are turned away.
    async fn greet(&self) {
        let now_ms = || self.global.now_ms();
        while !rt::shutdown_requested() {
            let after = match overload::level() {
                overload::Level::Overload => Duration::from_millis(10),
                _ => self.global.connections.too_soon_by(now_ms),
            };
            if after.is_zero() {
                break;
            }
            pause(after).await;
        }
        self.global.connections.count(now_ms, 1);
    }

    /// For one that this frontend has accepted: it gets its place also when the frontend is closed meanwhile.
    async fn place_anyway(self: &Arc<Self>) -> Open {
        self.place(&mut None).await.unwrap_or_else(|| self.take_anyway())
    }

    /// `has`: the place of the client at another frontend, which it gives up for the one here. `None`: this
    /// frontend is closed for good.
    async fn place(self: &Arc<Self>, has: &mut Option<Open>) -> Option<Open> {
        match self.take(has) {
            Ok(place) => Some(place),
            Err(no) => {
                if matches!(no, No::Room(Full::Process)) {
                    self.global.was_full.fetch_add(1, Ordering::Relaxed);
                }
                self.wait(has).await
            }
        }
    }

    #[cold]
    async fn wait(self: &Arc<Self>, has: &mut Option<Open>) -> Option<Open> {
        let place = Waiting { gate: self, number: self.global.line.numbers.fetch_add(1, Ordering::Relaxed) };
        loop {
            let mut stop = pin!(rt::wait_shutdown());
            let mut again = pin!(rt::sleep(ASK_AGAIN));
            let mut asked = false;
            let taken = poll_fn(|cx| {
                if stop.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Ok((!self.is_shut()).then(|| self.take_anyway())));
                }
                // First in line, then to look: whoever leaves from now on sees that we wait.
                self.global.line.join(place.number, self, cx.waker());
                match self.take(has) {
                    Ok(open) => Poll::Ready(Ok(Some(open))),
                    Err(No::Closed) if self.is_shut() => Poll::Ready(Ok(None)),
                    Err(No::Closed) => Poll::Pending,
                    Err(No::Room(full)) => {
                        if !std::mem::replace(&mut asked, true) {
                            sessions::make_room(self, full, self.how_many(full));
                        }
                        // Nobody may have rested for long enough yet.
                        again.as_mut().poll(cx).map(|()| Err(Duration::ZERO))
                    }
                    Err(No::Yet(after)) => {
                        // Leave the room-waiter queue while sleeping for a rate limit so a freed
                        // slot wakes a room-starved waiter instead of this sleeping task.
                        self.global.line.leave(place.number);
                        Poll::Ready(Err(after))
                    }
                }
            })
            .await;
            match taken {
                Ok(open) => return open,
                Err(after) if after.is_zero() => {}
                Err(after) => pause(after).await,
            }
        }
    }

    /// How many are to make room at a time: more than the one that waits, for others follow it,
    /// and to look for those who rest costs the same.
    fn how_many(&self, full: Full) -> usize {
        let most = match full {
            Full::Frontend => self.max_connections(),
            Full::Tls => self.global.most_tls,
            Full::Process => self.global.max_connections(),
        };
        (most / 64).clamp(1, 32) as usize
    }

    fn take(self: &Arc<Self>, has: &mut Option<Open>) -> Result<Open, No> {
        if !self.enabled() {
            return Err(No::Closed);
        }
        let global = &self.global;
        let now_ms = || global.now_ms();
        // (Who has a place already was counted when it came.)
        let rates = [has.is_none().then_some(&global.sessions), Some(&self.rate), self.tls.then_some(&global.tls)].into_iter().flatten();
        let after = rates.clone().map(|r| r.too_soon_by(now_ms)).max().unwrap_or_default();
        if !after.is_zero() {
            return Err(No::Yet(after));
        }
        if !add_below(&self.open, self.max_connections()) {
            return Err(No::Room(Full::Frontend));
        }
        if self.tls && !add_below(&global.open_tls, global.most_tls) {
            self.open.fetch_sub(1, Ordering::AcqRel);
            // Another loop of this frontend may have seen it full just now.
            global.line.wake_next(global);
            return Err(No::Room(Full::Tls));
        }
        if has.is_some() {
            // For a moment it counts twice; the place that it gives up below is one of these.
            global.open.fetch_add(1, Ordering::AcqRel);
        } else if !add_below(&global.open, global.max_connections()) {
            self.open.fetch_sub(1, Ordering::AcqRel);
            if self.tls {
                global.open_tls.fetch_sub(1, Ordering::AcqRel);
            }
            global.line.wake_next(global);
            return Err(No::Room(Full::Process));
        }
        rates.for_each(|r| r.count(now_ms, 1));
        drop(has.take());
        Ok(Open(self.clone()))
    }

    fn take_anyway(self: &Arc<Self>) -> Open {
        self.open.fetch_add(1, Ordering::AcqRel);
        self.global.open.fetch_add(1, Ordering::AcqRel);
        if self.tls {
            self.global.open_tls.fetch_add(1, Ordering::AcqRel);
        }
        Open(self.clone())
    }
}

/// How long a loop that found nobody to make room waits until it looks again.
const ASK_AGAIN: Duration = Duration::from_millis(250);

/// A panic in the rules turns away one client, not the whole accept loop.
fn ask(welcome: impl FnOnce() -> Result<(), Parting>) -> Result<(), Parting> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(welcome)).unwrap_or(Err(Parting::Close))
}

/// In short steps, because the limit may be lifted meanwhile.
async fn pause(time: Duration) {
    let _ = rt::timeout(time.min(Duration::from_millis(100)), rt::wait_shutdown()).await;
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
        if self.0.tls {
            global.open_tls.fetch_sub(1, Ordering::AcqRel);
        }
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

    /// Leaves the line without handing off a slot (the waiter is pausing on a rate limit).
    fn leave(&self, number: u64) {
        let mut line = self.lock();
        if let Ok(at) = line.binary_search_by_key(&number, |(n, ..)| *n) {
            line.remove(at);
            self.len.store(line.len(), Ordering::Relaxed);
        }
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
