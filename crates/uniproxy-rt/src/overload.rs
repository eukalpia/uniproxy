//! Overload detection: each runtime thread measures how late its event loop runs a 100 ms
//! timer (the loop's lag). The process level is the worst thread's: `Normal`, `Pressure`
//! (lag above [`PRESSURE`]: only reported) or `Overload` (above [`OVERLOAD`]: new connections
//! wait; those that are open are never closed for it). Levels go down only after the lag stays low for a second (hysteresis), so
//! the state does not flap at the threshold.

use std::cell::Cell;
use std::sync::atomic::{AtomicU8, AtomicU32, Ordering::Relaxed};
use std::time::{Duration, Instant};
use crate::note;

/// Loop lag above which the process is under pressure.
pub const PRESSURE: Duration = Duration::from_millis(100);
/// Loop lag above which the process is overloaded.
pub const OVERLOAD: Duration = Duration::from_millis(500);
const TICK: Duration = Duration::from_millis(100);
/// The most threads of a runtime: what they have to do is counted for no others.
pub const MAX_THREADS: usize = 1024;

/// Process overload level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Normal = 0,
    Pressure = 1,
    Overload = 2,
}

static LEVEL: AtomicU8 = AtomicU8::new(0);
/// Per thread: its current level as u8.
static THREAD_LEVEL: [AtomicU8; MAX_THREADS] = [const { AtomicU8::new(0) }; MAX_THREADS];
/// Per thread: the last measured lag, ms (for metrics).
static THREAD_LAG_MS: [AtomicU32; MAX_THREADS] = [const { AtomicU32::new(0) }; MAX_THREADS];
/// Per thread: the part of the last half second that its loop slept, percent.
static THREAD_IDLE: [AtomicU8; MAX_THREADS] = [const { AtomicU8::new(100) }; MAX_THREADS];
static THREADS: AtomicU32 = AtomicU32::new(0);
thread_local! {
    static IDLE: Cell<u8> = const { Cell::new(100) };
}
/// Per thread: when its monitor last ran, ms since `EPOCH` (0: not started).
static THREAD_BEAT_MS: [std::sync::atomic::AtomicU64; MAX_THREADS] =
    [const { std::sync::atomic::AtomicU64::new(0) }; MAX_THREADS];
static EPOCH: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();

fn epoch_ms() -> u64 {
    EPOCH.get_or_init(Instant::now).elapsed().as_millis() as u64 + 1
}

/// Maximum background event-loop threads started via [`crate::beside`].
pub(crate) const MAX_BESIDE: usize = 16;
/// Heartbeats for background event-loop threads (`0` means slot unused).
static BESIDE_BEAT_MS: [std::sync::atomic::AtomicU64; MAX_BESIDE] =
    [const { std::sync::atomic::AtomicU64::new(0) }; MAX_BESIDE];
/// Names of active background event-loop threads for watchdog diagnostics.
static BESIDE_NAMES: std::sync::Mutex<[Option<String>; MAX_BESIDE]> =
    std::sync::Mutex::new([const { None }; MAX_BESIDE]);

/// Reserves a watchdog slot for a [`crate::beside`] thread, releasing it on drop.
pub(crate) struct BesideWatch(Option<usize>);

impl BesideWatch {
    pub(crate) fn enter(name: &str) -> BesideWatch {
        let mut names = BESIDE_NAMES.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let slot = names.iter().position(Option::is_none);
        if let Some(i) = slot {
            names[i] = Some(name.to_owned());
            BESIDE_BEAT_MS[i].store(epoch_ms(), Relaxed);
        }
        BesideWatch(slot)
    }

    pub(crate) fn slot(&self) -> Option<usize> {
        self.0
    }
}

impl Drop for BesideWatch {
    fn drop(&mut self) {
        if let Some(i) = self.0.take() {
            BESIDE_BEAT_MS[i].store(0, Relaxed);
            let mut names = BESIDE_NAMES.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            names[i] = None;
        }
    }
}

/// Shows the watchdog that this background loop runs. It says nothing of how busy client threads
/// are: nobody waits for this one.
pub(crate) async fn beat_beside(slot: Option<usize>) {
    let Some(i) = slot else {
        return;
    };
    loop {
        BESIDE_BEAT_MS[i].store(epoch_ms(), Relaxed);
        crate::sleep(TICK).await;
    }
}

/// How long a thread's loop may stop before the watchdog acts.
pub const WATCHDOG: Duration = Duration::from_secs(10);
/// How often the watchdog looks.
const LOOK: Duration = Duration::from_secs(1);

/// What the watchdog has seen of one loop. It counts its own looks and not the time: while the process is
/// frozen (`docker pause`, a snapshot of the machine) the clock goes on, but neither the loops nor the
/// watchdog do, and afterwards the loops need a moment to beat again.
#[derive(Clone, Copy, Default)]
struct Watched {
    beat: u64,
    /// So many looks have found the same beat.
    same: u64,
}

impl Watched {
    /// Whether the loop has stood still for too long, now that its last beat is this one.
    fn is_stuck(&mut self, beat: u64) -> bool {
        self.same = if beat != 0 && beat == self.beat { self.same + 1 } else { 0 };
        self.beat = beat;
        self.same >= WATCHDOG.as_secs() / LOOK.as_secs()
    }
}

/// Starts the watchdog thread once per process: a runtime thread whose loop has not run for
/// [`WATCHDOG`] is stuck (an endless task, a blocking call); its connections are dead. The
/// process then exits with a diagnostic, so its supervisor restarts it in milliseconds,
/// rather than limping on with a frozen thread. `UNIPROXY_WATCHDOG=off` disables it.
pub(crate) fn start_watchdog() {
    static STARTED: std::sync::Once = std::sync::Once::new();
    if std::env::var("UNIPROXY_WATCHDOG").is_ok_and(|v| v == "off") {
        return;
    }
    STARTED.call_once(|| {
        let _ = std::thread::Builder::new().name("uniproxy-watchdog".into()).spawn(|| {
            let mut threads = vec![Watched::default(); MAX_THREADS];
            let mut beside = [Watched::default(); MAX_BESIDE];
            loop {
                std::thread::sleep(LOOK);
                let n = (THREADS.load(Relaxed) as usize).min(MAX_THREADS);
                for (i, (beat, watched)) in THREAD_BEAT_MS[..n].iter().zip(&mut threads).enumerate() {
                    if watched.is_stuck(beat.load(Relaxed)) {
                        give_up(&i.to_string(), watched.beat);
                    }
                }
                for (i, (beat, watched)) in BESIDE_BEAT_MS.iter().zip(&mut beside).enumerate() {
                    if watched.is_stuck(beat.load(Relaxed)) {
                        let name = BESIDE_NAMES.lock().unwrap_or_else(std::sync::PoisonError::into_inner)[i].clone();
                        give_up(&name.unwrap_or_else(|| format!("beside-{i}")), watched.beat);
                    }
                }
            }
        });
    });
}

fn give_up(thread: &str, beat: u64) -> ! {
    note!(
        "watchdog: event loop of thread {thread} has not run for {} ms (stuck task or blocking call); exiting so the supervisor restarts the process",
        epoch_ms().saturating_sub(beat)
    );
    note::flush();
    std::process::abort();
}

/// A thread that leaves the runtime is no longer watched.
pub(crate) fn unwatch(index: usize) {
    if index < MAX_THREADS {
        THREAD_BEAT_MS[index].store(0, Relaxed);
        THREAD_LEVEL[index].store(0, Relaxed);
        recompute();
    }
}

/// The current process level (one atomic load).
pub fn level() -> Level {
    match LEVEL.load(Relaxed) {
        2 => Level::Overload,
        1 => Level::Pressure,
        _ => Level::Normal,
    }
}

/// The worst thread's last loop lag.
pub fn max_lag() -> Duration {
    let n = (THREADS.load(Relaxed) as usize).min(MAX_THREADS);
    Duration::from_millis(u64::from(THREAD_LAG_MS[..n].iter().map(|a| a.load(Relaxed)).max().unwrap_or(0)))
}

/// How much of the last half second this thread had nothing to do, percent.
pub fn idle_here() -> u8 {
    IDLE.get()
}

/// The same of the thread `index`.
pub(crate) fn idle_of(index: usize) -> u8 {
    THREAD_IDLE.get(index).map_or(100, |idle| idle.load(Relaxed))
}

/// Whether the loop of the thread `index` is behind.
pub(crate) fn is_late(index: usize) -> bool {
    THREAD_LEVEL.get(index).is_some_and(|level| level.load(Relaxed) > 0)
}

/// The same of all threads, on average.
pub fn idle() -> u8 {
    let n = (THREADS.load(Relaxed) as usize).clamp(1, MAX_THREADS);
    (THREAD_IDLE[..n].iter().map(|a| u32::from(a.load(Relaxed))).sum::<u32>() / n as u32) as u8
}

/// The last lag of the thread `index`.
pub(crate) fn lag_of(index: usize) -> Duration {
    Duration::from_millis(THREAD_LAG_MS.get(index).map_or(0, |ms| ms.load(Relaxed)).into())
}

/// How many threads the runtime has.
pub(crate) fn threads() -> usize {
    (THREADS.load(Relaxed) as usize).min(MAX_THREADS)
}

fn recompute() {
    let n = (THREADS.load(Relaxed) as usize).min(MAX_THREADS);
    let worst = THREAD_LEVEL[..n].iter().map(|a| a.load(Relaxed)).max().unwrap_or(0);
    LEVEL.store(worst, Relaxed);
}

/// [`warn_when_blocked`], in microseconds. 0: nobody is told.
static WARN_AFTER_US: AtomicU32 = AtomicU32::new(0);
/// A thread tells of it again after this time at the earliest.
const WARN_AGAIN: Duration = Duration::from_secs(10);

/// Tells the operator when a thread has not come back to its connections for `after`.
pub fn warn_when_blocked(after: Option<Duration>) {
    WARN_AFTER_US.store(after.map_or(0, |t| t.as_micros().clamp(1, u32::MAX as u128) as u32), Relaxed);
}

/// What a thread has said about its being late.
#[derive(Default)]
struct Blocked {
    told: Option<Instant>,
    /// How often it was late since then.
    more: u32,
}

impl Blocked {
    fn see(&mut self, index: usize, lag: Duration) {
        let after = Duration::from_micros(WARN_AFTER_US.load(Relaxed).into());
        if after.is_zero() || lag < after {
            return;
        }
        if self.told.is_some_and(|told| told.elapsed() < WARN_AGAIN) {
            self.more += 1;
            return;
        }
        let before = if self.more > 0 { format!(", and {} times more since the last such line", self.more) } else { String::new() };
        crate::note!("warning: thread {index} did not come back to its connections for {lag:?}{before}");
        *self = Blocked { told: Some(Instant::now()), more: 0 };
    }
}

fn classify(lag: Duration) -> u8 {
    if lag >= OVERLOAD {
        2
    } else if lag >= PRESSURE {
        1
    } else {
        0
    }
}

/// Runs on every runtime thread (started by `Runtime::run`).
pub(crate) async fn monitor(index: usize, threads: usize) {
    if index >= MAX_THREADS {
        return;
    }
    THREADS.fetch_max(threads as u32, Relaxed);
    let mut calm_since: Option<Instant> = None;
    let mut half = (Instant::now(), crate::exec::slept());
    let mut blocked = Blocked::default();
    loop {
        THREAD_BEAT_MS[index].store(epoch_ms(), Relaxed);
        crate::figures::note(index, crate::exec::work_here());
        let before = Instant::now();
        crate::sleep(TICK).await;
        let lag = Instant::now().saturating_duration_since(before).saturating_sub(TICK);
        THREAD_LAG_MS[index].store(lag.as_millis().min(u32::MAX as u128) as u32, Relaxed);
        blocked.see(index, lag);
        let passed = half.0.elapsed();
        if passed >= Duration::from_millis(500) {
            let slept = crate::exec::slept();
            let part = slept.saturating_sub(half.1).as_micros() * 100 / passed.as_micros().max(1);
            IDLE.set(part.min(100) as u8);
            THREAD_IDLE[index].store(part.min(100) as u8, Relaxed);
            half = (Instant::now(), slept);
        }
        let measured = classify(lag);
        let current = THREAD_LEVEL[index].load(Relaxed);
        let next = if measured >= current {
            calm_since = None;
            measured
        } else {
            // Down only after a calm second.
            let since = *calm_since.get_or_insert_with(Instant::now);
            if since.elapsed() >= Duration::from_secs(1) {
                calm_since = None;
                measured
            } else {
                current
            }
        };
        if next != current {
            THREAD_LEVEL[index].store(next, Relaxed);
            recompute();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_loop_is_stuck_when_many_looks_find_the_same_beat() {
        let mut w = Watched::default();
        // One that has not begun, or has ended, is not watched.
        assert!((0..100).all(|_| !w.is_stuck(0)));
        assert!((1..100).all(|beat| !w.is_stuck(beat)));
        // However late a look comes, it is one look.
        assert!((0..9).all(|_| !w.is_stuck(99)) && !w.is_stuck(20_000));
        assert_eq!((0..11).map(|_| w.is_stuck(20_000)).position(|stuck| stuck), Some(9));
    }

    /// The first time is told at once, the others only in the next line.
    #[test]
    fn a_thread_that_was_blocked_is_told_of_now_and_then() {
        warn_when_blocked(Some(Duration::from_millis(20)));
        let mut blocked = Blocked::default();
        let ((), said) = crate::note::capture(|| {
            for ms in [5, 30, 40, 50] {
                blocked.see(3, Duration::from_millis(ms));
            }
            blocked.told = blocked.told.and_then(|t| t.checked_sub(WARN_AGAIN));
            blocked.see(3, Duration::from_millis(60));
        });
        warn_when_blocked(None);
        assert_eq!(said.len(), 2, "{said:?}");
        assert!(said[0].contains("thread 3") && said[0].contains("30ms"), "{said:?}");
        assert!(said[1].contains("60ms, and 2 times more"), "{said:?}");
        let ((), said) = crate::note::capture(|| Blocked::default().see(0, Duration::from_secs(5)));
        assert_eq!(said, [""; 0], "not asked for");
    }
}
