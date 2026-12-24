//! Applying a state file line to a server, and writing the server's state back in the same
//! terms: HAProxy's `srv_state_srv_update()` and `dump_servers_state()` (`server_state.c`,
//! `proxy.c`). Only what the process can change at run time is taken; see docs/config.md.

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering::Relaxed;

use super::server::{AdminState, Server};

/// `srv_op_state` values.
pub const STOPPED: u8 = 0;
pub const STARTING: u8 = 1;
pub const RUNNING: u8 = 2;
pub const STOPPING: u8 = 3;

/// `srv_admin_state` bits: forced maintenance, configured maintenance, forced drain.
const FMAINT: u8 = 0x01;
const CMAINT: u8 = 0x04;
const FDRAIN: u8 = 0x08;

/// `srv_check_state` / `srv_agent_state` bits: configured, enabled.
const CONFIGURED: u8 = 0x02;
const ENABLED: u8 = 0x04;

/// The fields of one state line that the server takes (the numbers are as the file has them).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Saved {
    pub op_state: u8,
    pub admin_state: u8,
    pub uweight: u16,
    pub iweight: u16,
    /// Seconds since the last change of the server's state.
    pub since_change: u64,
    pub check_status: u8,
    pub check_result: u8,
    pub check_health: u32,
    pub check_state: u8,
    pub agent_state: u8,
    /// The address, when the file has one, and the port (0: none).
    pub addr: Option<IpAddr>,
    pub port: u16,
}

impl Server {
    /// `srv_state_srv_update()`: applies a line of the state file. `check` is the thresholds
    /// `(rise, fall)` of the health check, `None` when nothing checks the server; the operational
    /// state comes from the file only when something does. Runs before the server serves.
    pub fn restore(&self, saved: &Saved, check: Option<(u32, u32)>) {
        let kept = &self.kept;
        if let Some((rise, fall)) = check {
            kept.set_thresholds(rise, fall);
            let (up, health) = health_from(saved, rise, fall);
            self.up.store(up, Relaxed);
            kept.set_health(health);
            kept.set_restored();
        }
        self.restore_admin(saved);
        if saved.iweight == self.initial_weight {
            self.weight.store(saved.uweight.min(256), Relaxed);
        }
        self.history.age(saved.since_change, super::server::monotonic_ms());
        kept.record(saved.check_status, saved.check_result);
        if check.is_some() && saved.check_state & CONFIGURED != 0 && saved.check_state & ENABLED == 0 {
            self.checks.store(false, Relaxed);
        }
        if saved.agent_state & CONFIGURED != 0 && saved.agent_state & ENABLED == 0 {
            self.set_agent_enabled(false);
        }
        self.restore_address(saved);
    }

    /// The admin state, as HAProxy's order of rules gives it: the configuration wins when it
    /// changed, else the forced maintenance and the drain of the file apply.
    fn restore_admin(&self, saved: &Saved) {
        let cfg = self.kept.configured_maint;
        let saved_cmaint = saved.admin_state & CMAINT != 0;
        let set = |st: AdminState| self.admin.store(st as u8, Relaxed);
        if saved_cmaint != cfg {
            set(if cfg { AdminState::Maint } else { AdminState::Ready });
        } else if saved.admin_state & FMAINT != 0 && !cfg {
            set(AdminState::Maint);
        } else if saved.admin_state & FMAINT == 0 && cfg {
            set(AdminState::Ready);
        }
        // A drain of the file stays with a weight that is zero in the configuration, and with a
        // weight that was positive before. It does not come back with a changed weight.
        let maint = self.admin_state() == AdminState::Maint;
        if !maint && saved.admin_state & FDRAIN != 0 && (saved.iweight > 0 || self.initial_weight == 0) {
            set(AdminState::Drain);
        }
    }

    /// The address: the caller passes `addr` only where it may be taken. A server whose configured
    /// address is a literal takes the moved address, with the moved port. A server whose name has no
    /// address yet takes the address of the file (as `init-addr last`), with the configured port.
    fn restore_address(&self, saved: &Saved) {
        let Some(ip) = saved.addr else { return };
        let host = self.place.name();
        let literal = host.parse::<SocketAddr>().is_ok();
        if !literal && self.is_placed() {
            return; // a name that has an address keeps it: its answer is newer than the file
        }
        let port = if literal && saved.port != 0 { saved.port } else { port_of(host) };
        if port == 0 {
            return;
        }
        self.move_to(vec![SocketAddr::new(ip, port)]);
    }

    /// The operational state, as HAProxy's `srv_op_state` shows it.
    pub fn op_state(&self) -> u8 {
        if self.admin_state() == AdminState::Maint {
            return STOPPED;
        }
        let Some((rise, fall)) = self.kept.thresholds() else {
            return if self.is_up() { RUNNING } else { STOPPED };
        };
        let full = rise + fall.max(1) - 1;
        match (self.is_up(), self.kept.health()) {
            (true, h) if h >= full => RUNNING,
            (true, _) => STOPPING,
            (false, 0) => STOPPED,
            (false, _) => STARTING,
        }
    }

    /// `srv_admin_state`, as HAProxy writes it: the maintenance that `disabled` in the configuration
    /// gives (CMAINT), and the state that the API set (FMAINT for maintenance, FDRAIN for drain).
    pub fn admin_bits(&self) -> u8 {
        let configured = if self.kept.configured_maint { CMAINT } else { 0 };
        configured
            | match self.admin_state() {
                AdminState::Ready => 0,
                AdminState::Drain => FDRAIN,
                AdminState::Maint => FMAINT,
            }
    }
}

/// The port of a configured `name:port` or `addr:port`; 0 when there is none.
fn port_of(host: &str) -> u16 {
    host.rsplit_once(':').and_then(|(_, p)| p.parse().ok()).unwrap_or(0)
}

/// `up` and the health counter that `srv_state_srv_update()` gives a server by its operational
/// state. A counter that does not fit the thresholds is set to the nearest value that fits.
fn health_from(saved: &Saved, rise: u32, fall: u32) -> (bool, u32) {
    let full = rise + fall.max(1) - 1;
    let h = saved.check_health;
    match saved.op_state {
        STOPPED => (false, 0),
        STARTING if rise == 1 => (true, full),
        STARTING if h < 1 || h >= rise => (false, rise.saturating_sub(1)),
        STARTING => (false, h),
        STOPPING if fall == 1 => (false, 0),
        STOPPING if h < rise || h > (rise + fall).saturating_sub(2) => (true, rise),
        STOPPING => (true, h),
        _ => (true, full),
    }
}

/// What a check that has run leaves on the server, for the state file and `show servers state`.
impl Server {
    /// The health check of this server runs with these thresholds, to these addresses.
    pub fn watch(&self, rise: u32, fall: u32, addr: Option<IpAddr>, port: u16) {
        self.kept.set_thresholds(rise, fall);
        self.kept.set_check_place(addr, port);
    }

    /// The health counter a server starts with, unless a state file gave it one.
    pub(crate) fn start_health(&self, from_config: u32) {
        if !self.kept.restored() {
            self.kept.set_health(from_config);
        }
    }

    /// The health counter and the state a check starts from: a restored one, else `from_config`.
    pub(crate) fn resume(&self, from_config: (bool, u32)) -> (bool, u32) {
        if self.kept.restored() { (self.is_up_raw(), self.kept.health()) } else { from_config }
    }

    fn is_up_raw(&self) -> bool {
        self.up.load(Relaxed)
    }

    /// The health counter after a check.
    pub(crate) fn record_health(&self, health: u32) {
        self.kept.set_health(health);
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
}

impl Server {
    /// `srv_check_state` ENABLED: the health checks are switched on (`enable health`), whether or
    /// not the server is in maintenance now.
    pub fn health_switched_on(&self) -> bool {
        self.checks.load(Relaxed) && !self.is_tracking()
    }
}
