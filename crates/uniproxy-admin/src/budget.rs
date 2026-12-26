//! Shared concurrency and reply-memory budgets for the single-threaded admin endpoint.
//!
//! Authenticated operators (`Level::Admin`) can always use the reserved half of the global
//! in-flight byte budget and are never blocked by unauthenticated (`Level::User`) clients.

use std::cell::Cell;
use std::rc::Rc;

use uniproxy_api::Level;

/// Total reply bytes buffered across all concurrent admin connections at once.
pub(crate) const MAX_INFLIGHT_BYTES: usize = 32 * 1024 * 1024;

/// Maximum share of [`MAX_INFLIGHT_BYTES`] that unauthenticated clients may hold together,
/// keeping the remaining half available for authenticated operators.
pub(crate) const MAX_UNAUTH_BYTES: usize = 16 * 1024 * 1024;

/// Maximum reply length of one authenticated `POST /api` batch.
pub(crate) const MAX_ADMIN_REPLY: usize = 16 * 1024 * 1024;

/// Maximum reply length of one unauthenticated `POST /api` batch: large enough for a `show stat`
/// dump of thousands of servers, small enough to stop batch amplification.
pub(crate) const MAX_UNAUTH_API_REPLY: usize = 2 * 1024 * 1024;

/// Concurrent unauthenticated requests actively generating or sending replies (exempting tiny
/// `/healthz` probes). Keeps slow unauthenticated readers from occupying every client slot.
pub(crate) const MAX_UNAUTH_ACTIVE: usize = 16;

/// Small status and error replies below this size are exempt from the byte budget so probes and
/// `503` refusals can always be sent.
pub(crate) const SMALL_REPLY_EXEMPT: usize = 4 * 1024;

#[derive(Clone, Default)]
pub(crate) struct Budget(Rc<BudgetInner>);

#[derive(Default)]
struct BudgetInner {
    total_bytes: Cell<usize>,
    unauth_bytes: Cell<usize>,
    unauth_active: Cell<usize>,
}

impl Budget {
    /// Claims one of [`MAX_UNAUTH_ACTIVE`] concurrent slots for an unauthenticated request.
    pub(crate) fn take_unauth_slot(&self) -> Option<UnauthSlot> {
        let cur = self.0.unauth_active.get();
        if cur >= MAX_UNAUTH_ACTIVE {
            return None;
        }
        self.0.unauth_active.set(cur + 1);
        Some(UnauthSlot(self.0.clone()))
    }

    /// Starts tracking reply bytes for one request at `level`. All reserved bytes are returned
    /// automatically when the guard drops.
    pub(crate) fn reserve(&self, level: Level) -> BytesGuard {
        BytesGuard { inner: self.0.clone(), level, held: 0 }
    }

    #[cfg(test)]
    pub(crate) fn total_bytes(&self) -> usize {
        self.0.total_bytes.get()
    }

    #[cfg(test)]
    pub(crate) fn unauth_bytes(&self) -> usize {
        self.0.unauth_bytes.get()
    }

    #[cfg(test)]
    pub(crate) fn unauth_active(&self) -> usize {
        self.0.unauth_active.get()
    }
}

/// Active unauthenticated request slot. Released on drop.
pub(crate) struct UnauthSlot(Rc<BudgetInner>);

impl Drop for UnauthSlot {
    fn drop(&mut self) {
        self.0.unauth_active.set(self.0.unauth_active.get().saturating_sub(1));
    }
}

/// In-flight reply bytes reserved for one request. Released on drop.
pub(crate) struct BytesGuard {
    inner: Rc<BudgetInner>,
    level: Level,
    held: usize,
}

impl BytesGuard {
    /// Additional bytes this request may still reserve without exceeding its budget.
    pub(crate) fn available(&self) -> usize {
        let global = MAX_INFLIGHT_BYTES.saturating_sub(self.inner.total_bytes.get());
        if self.level >= Level::Admin {
            global
        } else {
            global.min(MAX_UNAUTH_BYTES.saturating_sub(self.inner.unauth_bytes.get()))
        }
    }

    /// Reserves `add` more bytes if room remains.
    pub(crate) fn try_grow(&mut self, add: usize) -> bool {
        if add == 0 {
            return true;
        }
        if add > self.available() {
            return false;
        }
        self.held += add;
        self.inner.total_bytes.set(self.inner.total_bytes.get() + add);
        if self.level < Level::Admin {
            self.inner.unauth_bytes.set(self.inner.unauth_bytes.get() + add);
        }
        true
    }

    /// Adjusts the reservation to `want` bytes (shrinking immediately or growing if room remains).
    pub(crate) fn set_exact(&mut self, want: usize) -> bool {
        if want <= self.held {
            let release = self.held - want;
            self.held = want;
            self.inner.total_bytes.set(self.inner.total_bytes.get().saturating_sub(release));
            if self.level < Level::Admin {
                self.inner.unauth_bytes.set(self.inner.unauth_bytes.get().saturating_sub(release));
            }
            return true;
        }
        self.try_grow(want - self.held)
    }

    /// Releases all bytes currently reserved by this guard.
    pub(crate) fn release(&mut self) {
        let _ = self.set_exact(0);
    }
}

impl Drop for BytesGuard {
    fn drop(&mut self) {
        self.release();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unauthenticated_flood_stays_within_slot_and_byte_caps_while_admin_keeps_reserved_room() {
        let budget = Budget::default();
        let mut slots = Vec::new();
        let mut guards = Vec::new();
        for _ in 0..256 {
            if let Some(slot) = budget.take_unauth_slot() {
                slots.push(slot);
                let mut g = budget.reserve(Level::User);
                let _ = g.try_grow(MAX_UNAUTH_API_REPLY);
                guards.push(g);
            }
        }
        assert_eq!(slots.len(), MAX_UNAUTH_ACTIVE);
        assert_eq!(budget.unauth_active(), MAX_UNAUTH_ACTIVE);
        assert!(budget.unauth_bytes() <= MAX_UNAUTH_BYTES);
        assert_eq!(budget.total_bytes(), MAX_UNAUTH_BYTES);

        // Even while all unauthenticated slots and bytes are saturated, an authenticated
        // operator can still reserve a full 16 MiB reply.
        let mut admin = budget.reserve(Level::Admin);
        assert!(admin.try_grow(MAX_ADMIN_REPLY));
        assert_eq!(budget.total_bytes(), MAX_INFLIGHT_BYTES);
        assert!(!admin.try_grow(1), "global cap holds");

        drop(admin);
        drop(guards);
        drop(slots);
        assert_eq!(budget.total_bytes(), 0);
        assert_eq!(budget.unauth_bytes(), 0);
        assert_eq!(budget.unauth_active(), 0);
    }

    #[test]
    fn honest_concurrent_and_sequential_monitoring_scrapes_succeed() {
        let budget = Budget::default();
        // 16 concurrent unauthenticated scrapes of 1 MiB each all fit within the 16 MiB cap.
        let mut active = Vec::new();
        for _ in 0..MAX_UNAUTH_ACTIVE {
            let slot = budget.take_unauth_slot().expect("slot free");
            let mut g = budget.reserve(Level::User);
            assert!(g.try_grow(1024 * 1024));
            active.push((slot, g));
        }
        drop(active);
        // Sequential bursts release cleanly with zero drift.
        for _ in 0..100 {
            let _slot = budget.take_unauth_slot().expect("slot reused");
            let mut g = budget.reserve(Level::User);
            assert!(g.try_grow(4 * 1024 * 1024));
        }
        assert_eq!(budget.total_bytes(), 0);
        assert_eq!(budget.unauth_active(), 0);
    }
}
