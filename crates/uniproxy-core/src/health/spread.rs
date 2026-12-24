//! `spread-checks` and `max-spread-checks` (HAProxy `check.c`): the interval of a health check is
//! moved at random by up to the given percent, and the first checks of the servers start within
//! the smallest interval, at most as far apart as `max-spread-checks` allows.

use std::cell::Cell;
use std::sync::OnceLock;
use std::time::Duration;

/// The settings of the process: percent and the cap of the first checks' span.
static SETTINGS: OnceLock<(u8, Option<Duration>)> = OnceLock::new();

/// Sets the settings from the configuration. The first call counts; later ones change nothing.
pub fn set(percent: u8, max: Option<Duration>) {
    let _ = SETTINGS.set((percent.min(50), max));
}

fn settings() -> (u8, Option<Duration>) {
    SETTINGS.get().copied().unwrap_or((0, None))
}

thread_local! {
    /// xorshift64 state, never zero.
    static RNG: Cell<u64> = Cell::new(seed());
}

fn seed() -> u64 {
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos() as u64);
    (nanos ^ u64::from(std::process::id()).rotate_left(32)) | 1
}

/// A number in `[0, 1)`.
fn unit() -> f64 {
    RNG.with(|s| {
        let mut x = s.get();
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        s.set(x);
        (x >> 11) as f64 / (1u64 << 53) as f64
    })
}

/// `interval` moved by up to `spread-checks` percent, either way, as HAProxy's `rv -= 2 * rv * rand`.
pub fn jitter(interval: Duration) -> Duration {
    let (percent, _) = settings();
    if percent == 0 {
        return interval;
    }
    let rv = interval.as_secs_f64() * f64::from(percent) / 100.0;
    let moved = rv - 2.0 * rv * unit();
    Duration::from_secs_f64((interval.as_secs_f64() + moved).max(0.0))
}

/// The span over which the first checks of `servers` servers start: the smallest interval, moved by
/// the spread, capped by `max-spread-checks`.
pub fn first_span(smallest: Duration) -> Duration {
    let (_, max) = settings();
    let span = jitter(smallest);
    match max {
        Some(cap) => span.min(cap),
        None => span,
    }
}
