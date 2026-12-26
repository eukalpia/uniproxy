//! What has happened to a server, for the statistics.

use std::sync::atomic::{AtomicI64, AtomicU64, Ordering::Relaxed};
use std::time::Duration;

pub(super) struct History {
    failed_checks: AtomicU64,
    went_down: AtomicU64,
    /// Signed: a state file may say that the state began before this process did.
    changed_at_ms: AtomicI64,
}

/// A server's past, as the statistics show it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Past {
    /// Checks that failed before the server was down (`chkfail` in HAProxy).
    pub failed_checks: u64,
    /// How often it went from up to down.
    pub went_down: u64,
    /// How long it has been as it is, up or down.
    pub unchanged_for: Duration,
}

impl History {
    pub(super) fn from(now_ms: u64) -> History {
        History { failed_checks: AtomicU64::new(0), went_down: AtomicU64::new(0), changed_at_ms: AtomicI64::new(now_ms as i64) }
    }

    pub(super) fn check_failed(&self) {
        self.failed_checks.fetch_add(1, Relaxed);
    }

    pub(super) fn changed(&self, up: bool, now_ms: u64) {
        self.changed_at_ms.store(now_ms as i64, Relaxed);
        if !up {
            self.went_down.fetch_add(1, Relaxed);
        }
    }

    /// The numbers begin again (`clear counters all`).
    pub(super) fn clear(&self) {
        self.failed_checks.store(0, Relaxed);
        self.went_down.store(0, Relaxed);
    }

    /// The state has been as it is for `secs` seconds already (a state file).
    pub(super) fn age(&self, secs: u64, now_ms: u64) {
        let secs = i64::try_from(secs).unwrap_or(i64::MAX / 2000);
        self.changed_at_ms.store((now_ms as i64).saturating_sub(secs.saturating_mul(1000)), Relaxed);
    }

    pub(super) fn read(&self, now_ms: u64) -> Past {
        Past {
            failed_checks: self.failed_checks.load(Relaxed),
            went_down: self.went_down.load(Relaxed),
            unchanged_for: Duration::from_millis((now_ms as i64).saturating_sub(self.changed_at_ms.load(Relaxed)).max(0) as u64),
        }
    }
}
