//! HAProxy `track`: a server that runs no checks and takes the state of another one.

use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, MutexGuard, PoisonError, Weak};

use super::server::Server;

impl Server {
    pub fn is_tracking(&self) -> bool {
        self.tracked.get().is_some()
    }

    /// The server that this one tracks, as the configuration names it.
    pub fn tracked_server(&self) -> Option<Arc<Server>> {
        self.tracked.get().cloned()
    }

    /// Whether its maintenance comes from the server it tracks (HAProxy `MAINT (via ...)`).
    pub fn inherits_maint(&self) -> bool {
        self.inherited_admin.load(Relaxed) == super::server::AdminState::Maint as u8
    }

    /// Takes the state of `target` from now on. Called once, before any check runs. `target` may
    /// track another server itself; the configuration has no loops.
    pub fn track(self: &Arc<Self>, target: &Arc<Server>) {
        if self.tracked.set(target.clone()).is_ok() {
            target.followers().push(Arc::downgrade(self));
            target.pass_on(true);
        }
    }

    /// Whether another server takes its state from this one.
    pub(super) fn is_tracked(&self) -> bool {
        self.followers().iter().filter_map(Weak::upgrade).any(|f| !f.is_gone())
    }

    fn followers(&self) -> MutexGuard<'_, Vec<Weak<Server>>> {
        self.followers.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Gives the state to the servers that track this one: up or down, and draining or in
    /// maintenance. The lock is held until they have it, so that of two threads which change the
    /// state the one that reads it last is the one that gives it last. `quiet`: at the start,
    /// where it does not count as a change.
    pub(super) fn pass_on(&self, quiet: bool) {
        for f in self.followers().iter().filter_map(Weak::upgrade) {
            let take = || {
                f.up.store(self.is_up(), Relaxed);
                f.inherited_admin.store(self.admin_state() as u8, Relaxed);
                f.stopping.store(self.is_stopping(), Relaxed);
            };
            if quiet {
                take();
                f.pass_on(true);
            } else {
                f.change(take);
            }
        }
    }
}
