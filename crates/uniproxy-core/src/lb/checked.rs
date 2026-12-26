//! The health counter of a server (HAProxy's `check.health`) and all that moves it: its checks, the
//! operator's word, and its coming back. There is one counter, on the server, so that whoever comes
//! next goes on from where the one before has left it.

use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering::{Relaxed, SeqCst}};
use std::sync::{Mutex, PoisonError};
use std::task::{Poll, Waker};
use std::time::Instant;

use uniproxy_config::model::InitState;
use uniproxy_rt as rt;

use super::server::{AdminState, Server, monotonic_ms};
use crate::health::{CheckLayer, step_state};

/// What a check has found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Finding {
    Good,
    /// It is well, and asks for no new clients: a 404 with `disable_on_404`, or a rule that says so.
    Leaving,
    Bad,
}

/// The state after a result has been counted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Counted {
    pub up: bool,
    pub health: u32,
    /// It has gone up or down by this result.
    pub changed: bool,
}

/// Asks the check of a server not to wait until it is due.
#[derive(Default)]
pub(super) struct Hurry {
    asked: AtomicBool,
    sleeper: Mutex<Option<Waker>>,
}

impl Hurry {
    fn sleeper(&self) -> std::sync::MutexGuard<'_, Option<Waker>> {
        self.sleeper.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn ask(&self) {
        self.asked.store(true, SeqCst);
        let sleeper = self.sleeper().take();
        sleeper.into_iter().for_each(Waker::wake);
    }

    /// Whether somebody has asked since the last time. If not, whoever does will wake `waker`.
    fn is_asked(&self, waker: &Waker) -> bool {
        if self.asked.swap(false, SeqCst) {
            return true;
        }
        *self.sleeper() = Some(waker.clone());
        self.asked.swap(false, SeqCst)
    }
}

impl Server {
    /// The health check of this server runs with these thresholds, to these addresses.
    pub fn watch(&self, rise: u32, fall: u32, addr: Option<IpAddr>, port: u16) {
        self.kept.set_thresholds(rise, fall);
        self.kept.set_check_place(addr, port);
    }

    /// What it counts as until its first check, `(up, counter)`, unless a state file has said it; and
    /// `init`, by which it begins anew whenever it comes back. That is no change: the statistics do
    /// not count it.
    pub(crate) fn begin(&self, (up, health): (bool, u32), init: InitState, layer: CheckLayer) {
        if self.is_tracking() {
            return; // the state comes from the tracked server
        }
        self.kept.set_init(init);
        self.checked.store(layer as u8, Relaxed);
        if !self.kept.restored() {
            self.up.store(up, Relaxed);
            self.kept.set_health(health);
        }
        self.pass_on_quietly();
    }

    /// Up or down by its checks, and the counter of them.
    pub(crate) fn health(&self) -> (bool, u32) {
        (self.up.load(Relaxed), self.kept.health())
    }

    /// Changes whenever what a check has found of the server before is no longer true of it.
    pub(crate) fn era(&self) -> u32 {
        self.kept.era()
    }

    /// Counts what a check has found that began in `era`. `None`: it does not count, for the server
    /// has been away since then, or is in maintenance.
    pub(crate) fn count(&self, found: Finding, era: u32) -> Option<Counted> {
        let (rise, fall) = self.kept.thresholds()?;
        self.change(|| {
            if self.admin_state() == AdminState::Maint || self.kept.era() != era {
                return None;
            }
            let (was_up, health) = self.health();
            if found == Finding::Bad && health > 0 {
                self.history.check_failed();
            }
            let (up, health, changed) = step_state(was_up, health, rise, fall, found != Finding::Bad);
            self.up.store(up, Relaxed);
            self.kept.set_health(health);
            // HAProxy has one state for all of this: up, down, or stopping, and the last check says which.
            match found {
                Finding::Leaving if up => self.stopping.store(true, Relaxed),
                Finding::Good if up => self.stopping.store(false, Relaxed),
                _ if !up => self.stopping.store(false, Relaxed),
                _ => {}
            }
            Some(Counted { up, health, changed })
        })
    }

    /// The next check that fails takes it down (HAProxy `on-error sudden-death`).
    pub(crate) fn weaken(&self) {
        if let Some((rise, _)) = self.kept.thresholds() {
            self.change(|| {
                if self.up.load(Relaxed) {
                    self.history.check_failed();
                    self.kept.set_health(rise);
                }
            });
        }
    }

    /// Errors of live traffic have taken it down (HAProxy `on-error mark-down`). `false`: it was down.
    pub(crate) fn mark_down(&self) -> bool {
        self.change(|| {
            let was_up = self.up.load(Relaxed);
            if was_up {
                self.history.check_failed();
                self.count_as(false);
                self.stopping.store(false, Relaxed);
            }
            was_up
        })
    }

    /// It is up or down as if all its checks had said so, until the next ones say otherwise: `set server
    /// <b>/<s> health up`, `stopping` and `down`. `stopping`: it takes no new clients and keeps those that
    /// are meant for it (see [`Server::takes_its_own`]).
    pub fn set_health(&self, up: bool, stopping: bool) {
        self.change(|| {
            self.count_as(up);
            self.stopping.store(stopping, Relaxed);
        });
    }

    /// [`Server::set_health`] that leaves it stopping if it is.
    pub fn set_up(&self, up: bool) {
        self.change(|| self.count_as(up));
    }

    fn count_as(&self, up: bool) {
        self.up.store(up, Relaxed);
        let full = self.kept.thresholds().map_or(0, |(rise, fall)| rise + fall.max(1) - 1);
        self.kept.set_health(if up { full } else { 0 });
    }

    /// It is back: out of maintenance, or its name has an address again. HAProxy
    /// (`_srv_update_status_adm`) lets it have requests at once, unless `init_state` says otherwise,
    /// and the first check decides. Only within [`Server::change`].
    pub(super) fn comes_back(&self) {
        if self.is_tracking() {
            return; // the state comes from the tracked server
        }
        let (up, health) = self.anew();
        self.up.store(up, Relaxed);
        self.kept.set_health(health);
        self.stopping.store(false, Relaxed);
        self.check_now();
    }

    /// Another server is at its place now, for it has another address. As if it had
    /// [come back](Server::comes_back), but that one that was down has to pass a check first: where
    /// answers of DNS vary, a dead service would otherwise be up again with each of them.
    pub(super) fn is_another(&self) {
        if self.is_tracking() {
            return;
        }
        let (up, health) = match (self.up.load(Relaxed), self.anew()) {
            (false, (true, rise)) => (false, rise - 1),
            (_, anew) => anew,
        };
        if up && self.takes_its_own() {
            self.up_at_ms.store(monotonic_ms(), Relaxed);
        }
        self.up.store(up, Relaxed);
        self.kept.set_health(health);
        self.check_now();
    }

    /// The state of one of whom nothing is known: the next check decides, up or down.
    fn anew(&self) -> (bool, u32) {
        let rise = self.kept.thresholds().map_or(1, |(rise, _)| rise.max(1));
        match self.kept.init() {
            Some(InitState::Down) => (false, rise - 1),
            Some(InitState::FullyDown) => (false, 0),
            Some(InitState::Up | InitState::FullyUp) | None => (true, rise),
        }
    }

    fn check_now(&self) {
        self.kept.next_era();
        self.hurry.ask();
    }

    /// Sleeps until its next check is `due`, or is to run before that.
    pub(crate) async fn check_is_due(&self, due: Instant) {
        let mut nap = std::pin::pin!(rt::sleep_until(due));
        std::future::poll_fn(|cx| match self.hurry.is_asked(cx.waker()) {
            true => Poll::Ready(()),
            false => nap.as_mut().poll(cx).map(|_| ()),
        })
        .await;
    }

    /// The `HCHK_STATUS_*` and `CHK_RES_*` codes of the last check.
    pub(crate) fn record_check(&self, status: u8, result: u8) {
        self.kept.record(status, result);
    }

    /// `srv_check_health`: the counter, 0 when nothing checks the server.
    pub fn check_health(&self) -> u32 {
        if self.kept.thresholds().is_some() { self.kept.health() } else { 0 }
    }

    pub fn check_status(&self) -> u8 {
        self.kept.status()
    }

    pub fn check_result(&self) -> u8 {
        self.kept.result()
    }

    /// The `(rise, fall)` of the check, `None` when nothing checks the server.
    pub fn check_thresholds(&self) -> Option<(u32, u32)> {
        self.kept.thresholds()
    }

    /// `srv_check_addr` and `srv_check_port`: where the checks go, as configured.
    pub fn check_place(&self) -> (Option<IpAddr>, u16) {
        self.kept.check_place()
    }

    /// `srv_check_state` ENABLED: the health checks are switched on (`enable health`), whether or
    /// not the server is in maintenance now.
    pub fn health_switched_on(&self) -> bool {
        self.checks.load(Relaxed) && !self.is_tracking()
    }
}
