//! What the state file keeps of a server besides its weight and admin state: the health counter
//! and the thresholds it runs between, the result of the last check, and whether the maintenance
//! comes from the configuration or from the runtime API.

use std::net::IpAddr;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU16, AtomicU32, Ordering::Relaxed};

use uniproxy_config::model::InitState;

#[derive(Default)]
pub(super) struct Kept {
    /// `disabled` in the configuration.
    pub(super) configured_maint: bool,
    /// `rise` and `fall` of its health check; both 0 when nothing checks it.
    rise: AtomicU32,
    fall: AtomicU32,
    /// HAProxy's health counter, from 0 to `rise + fall - 1` (see `health::state`).
    health: AtomicU32,
    /// `HCHK_STATUS_*` and `CHK_RES_*` of the last check.
    status: AtomicU8,
    result: AtomicU8,
    /// The state came from the state file: the first check goes on from it.
    restored: AtomicBool,
    /// Where the checks go, as configured (`health.addr`, `health.port`); 0: the server's port.
    check_port: AtomicU16,
    check_addr: OnceLock<IpAddr>,
    /// `init_state` of its health check.
    init: OnceLock<InitState>,
    /// How often it has come back or moved: see [`Server::era`](super::Server::era).
    era: AtomicU32,
}

impl Kept {
    pub(super) fn new(configured_maint: bool) -> Kept {
        Kept { configured_maint, ..Kept::default() }
    }

    /// `(rise, fall)` when a check runs.
    pub(super) fn thresholds(&self) -> Option<(u32, u32)> {
        match self.rise.load(Relaxed) {
            0 => None,
            rise => Some((rise, self.fall.load(Relaxed))),
        }
    }

    pub(super) fn set_thresholds(&self, rise: u32, fall: u32) {
        self.fall.store(fall, Relaxed);
        self.rise.store(rise, Relaxed);
    }

    pub(super) fn health(&self) -> u32 {
        self.health.load(Relaxed)
    }

    pub(super) fn set_health(&self, health: u32) {
        self.health.store(health, Relaxed);
    }

    pub(super) fn init(&self) -> Option<InitState> {
        self.init.get().copied()
    }

    pub(super) fn set_init(&self, init: InitState) {
        let _ = self.init.set(init);
    }

    pub(super) fn era(&self) -> u32 {
        self.era.load(Relaxed)
    }

    pub(super) fn next_era(&self) {
        self.era.fetch_add(1, Relaxed);
    }

    pub(super) fn status(&self) -> u8 {
        self.status.load(Relaxed)
    }

    pub(super) fn result(&self) -> u8 {
        self.result.load(Relaxed)
    }

    pub(super) fn record(&self, status: u8, result: u8) {
        self.status.store(status, Relaxed);
        self.result.store(result, Relaxed);
    }

    pub(super) fn restored(&self) -> bool {
        self.restored.load(Relaxed)
    }

    pub(super) fn set_restored(&self) {
        self.restored.store(true, Relaxed);
    }

    /// The address and port of the checks, as configured; `None` and 0 when they are the server's.
    pub(super) fn check_place(&self) -> (Option<IpAddr>, u16) {
        (self.check_addr.get().copied(), self.check_port.load(Relaxed))
    }

    pub(super) fn set_check_place(&self, addr: Option<IpAddr>, port: u16) {
        if let Some(addr) = addr {
            let _ = self.check_addr.set(addr);
        }
        self.check_port.store(port, Relaxed);
    }
}
