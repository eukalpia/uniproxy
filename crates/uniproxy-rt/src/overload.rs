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
pub(crate) const MAX_THREADS: usize = 1024;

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

/// The same of the loop beside those of the clients, see [`crate::beside`].
static BESIDE_BEAT_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Shows the watchdog that this loop runs. It says nothing of how busy the process is: nobody waits
/// for this one.
pub(crate) async fn beat_beside() {
    loop {
        BESIDE_BEAT_MS.store(epoch_ms(), Relaxed);
        crate::sleep(TICK).await;
    }
}

/// How long a thread's loop may stop before the watchdog acts.
pub const WATCHDOG: Duration = Duration::from_secs(10);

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
            loop {
                std::thread::sleep(Duration::from_secs(1));
                let now = epoch_ms();
                let n = (THREADS.load(Relaxed) as usize).min(MAX_THREADS);
                let of_clients = THREAD_BEAT_MS[..n].iter().enumerate().map(|(i, beat)| (i.to_string(), beat));
                for (i, beat) in of_clients.chain([("beside".to_owned(), &BESIDE_BEAT_MS)]) {
                    let last = beat.load(Relaxed);
                    if last != 0 && now.saturating_sub(last) > WATCHDOG.as_millis() as u64 {
                        note!(
                            "watchdog: event loop of thread {i} has not run for {} ms (stuck task or blocking call); exiting so the supervisor restarts the process",
                            now - last
                        );
                        note::flush();
                        std::process::abort();
                    }
                }
            }
        });
    });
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
    THREAD_IDLE[index].load(Relaxed)
}

/// Whether the loop of the thread `index` is behind.
pub(crate) fn is_late(index: usize) -> bool {
    THREAD_LEVEL[index].load(Relaxed) > 0
}

/// The same of all threads, on average.
pub fn idle() -> u8 {
    let n = (THREADS.load(Relaxed) as usize).clamp(1, MAX_THREADS);
    (THREAD_IDLE[..n].iter().map(|a| u32::from(a.load(Relaxed))).sum::<u32>() / n as u32) as u8
}

fn recompute() {
    let n = (THREADS.load(Relaxed) as usize).min(MAX_THREADS);
    let worst = THREAD_LEVEL[..n].iter().map(|a| a.load(Relaxed)).max().unwrap_or(0);
    LEVEL.store(worst, Relaxed);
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
    loop {
        THREAD_BEAT_MS[index].store(epoch_ms(), Relaxed);
        let before = Instant::now();
        crate::sleep(TICK).await;
        let lag = Instant::now().saturating_duration_since(before).saturating_sub(TICK);
        THREAD_LAG_MS[index].store(lag.as_millis().min(u32::MAX as u128) as u32, Relaxed);
        let passed = half.0.elapsed();
        if passed >= Duration::from_millis(500) {
            let slept = crate::exec::slept();
            let part = (slept - half.1).as_micros() * 100 / passed.as_micros();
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
