//! HAProxy `track`: a server that runs no checks and takes the state of another one.

use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use super::server::Server;

/// Serializes wiring of `track` edges so concurrent calls cannot form a cycle.
static TRACK_LOCK: Mutex<()> = Mutex::new(());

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
    /// track another server itself; self-tracking and cycles are refused so state propagation can
    /// never recurse infinitely or deadlock.
    pub fn track(self: &Arc<Self>, target: &Arc<Server>) {
        let _guard = TRACK_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
        let mut cur = Some(target.clone());
        while let Some(next) = cur {
            if Arc::ptr_eq(&next, self) {
                return;
            }
            cur = next.tracked.get().cloned();
        }
        if self.tracked.set(target.clone()).is_ok() {
            let mut followers = target.followers();
            // Servers come and go: those that have gone are not kept for as long as this one lives.
            followers.retain(|f| f.strong_count() > 0);
            followers.push(Arc::downgrade(self));
            drop(followers);
            target.pass_on_quietly();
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
    /// maintenance. Its [turn](Server::turn) is held until they have it, so that of two threads which
    /// change the state the one that reads it last is the one that gives it last. `quiet`: at the start,
    /// where it does not count as a change.
    pub(super) fn pass_on(&self, quiet: bool) {
        // Out of the list first. A follower that is back looks at the servers of its pool, and whoever
        // removes one of those has them locked and looks at this list.
        let followers: Vec<Arc<Server>> = self.followers().iter().filter_map(Weak::upgrade).collect();
        for f in followers {
            let take = || {
                f.up.store(self.is_up(), Relaxed);
                f.inherited_admin.store(self.admin_state() as u8, Relaxed);
                f.stopping.store(self.is_stopping(), Relaxed);
            };
            if quiet {
                let _turn = f.turn();
                take();
                f.pass_on(true);
            } else {
                f.change(take);
            }
        }
    }

    /// [`Server::pass_on`] for a server that is being set up.
    pub(super) fn pass_on_quietly(&self) {
        let _turn = self.turn();
        self.pass_on(true);
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Algo, Pool, ServerSpec};

    #[test]
    fn followers_that_have_gone_are_forgotten() {
        let of = |port: u16| Pool::with_limits(vec![ServerSpec::new(std::net::SocketAddr::from(([127, 0, 0, 1], port)))], Algo::RoundRobin);
        let target = of(1).servers()[0].clone();
        let stays = of(2).servers()[0].clone();
        stays.track(&target);
        for port in 3..100 {
            of(port).servers()[0].track(&target);
        }
        assert!(target.followers().len() <= 2, "{}", target.followers().len());
        target.set_up(false);
        assert!(!stays.is_up());
    }
}
