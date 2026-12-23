//! What has happened to a server, for the statistics.

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Duration;

pub(super) struct History {
    failed_checks: AtomicU64,
    went_down: AtomicU64,
    changed_at_ms: AtomicU64,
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
        History { failed_checks: AtomicU64::new(0), went_down: AtomicU64::new(0), changed_at_ms: AtomicU64::new(now_ms) }
    }

    pub(super) fn check_failed(&self) {
        self.failed_checks.fetch_add(1, Relaxed);
    }

    pub(super) fn changed(&self, up: bool, now_ms: u64) {
        self.changed_at_ms.store(now_ms, Relaxed);
        if !up {
            self.went_down.fetch_add(1, Relaxed);
        }
    }

    pub(super) fn read(&self, now_ms: u64) -> Past {
        Past {
            failed_checks: self.failed_checks.load(Relaxed),
            went_down: self.went_down.load(Relaxed),
            unchanged_for: Duration::from_millis(now_ms.saturating_sub(self.changed_at_ms.load(Relaxed))),
        }
    }
}
