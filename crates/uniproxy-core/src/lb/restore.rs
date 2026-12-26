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
    /// Its agent, which it still has, has said that it is down.
    pub agent_down: bool,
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
            // Until its next check that passes, as before.
            self.stopping.store(up && saved.op_state == STOPPING, Relaxed);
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
        } else {
            self.agent_down.store(saved.agent_down, Relaxed);
        }
        self.restore_address(saved);
        self.pass_on_quietly();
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
    /// address yet takes the address of the file (as `init-addr last`), with the configured port. The
    /// name of SRV records has none: their port is that of the file, too.
    fn restore_address(&self, saved: &Saved) {
        let Some(ip) = saved.addr else { return };
        let host = self.place.name();
        let literal = host.parse::<SocketAddr>().is_ok();
        if !literal && self.is_placed() {
            return; // a name that has an address keeps it: its answer is newer than the file
        }
        let configured = port_of(host);
        let port = if (literal || configured == 0) && saved.port != 0 { saved.port } else { configured };
        if port == 0 {
            return;
        }
        self.place.set(vec![SocketAddr::new(ip, port)]);
        self.refresh_cookie();
    }

    /// The operational state, as HAProxy's `srv_op_state` shows it.
    pub fn op_state(&self) -> u8 {
        if self.admin_state() == AdminState::Maint {
            return STOPPED;
        }
        let coming = self.kept.thresholds().is_some_and(|(rise, _)| (1..rise).contains(&self.kept.health()));
        match self.is_up() {
            true if self.is_stopping() => STOPPING,
            true => RUNNING,
            false if coming => STARTING,
            false => STOPPED,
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

/// The port of a configured `name:port` or `addr:port`, also with the number that each of several
/// servers of one name has (`name:port/2`); 0 when there is none.
fn port_of(host: &str) -> u16 {
    let host = match host.rsplit_once('/') {
        Some((name, number)) if number.parse::<u32>().is_ok() => name,
        _ => host,
    };
    host.rsplit_once(':').and_then(|(_, p)| p.parse().ok()).unwrap_or(0)
}

/// `up` and the health counter that `srv_state_srv_update()` gives a server by its operational
/// state. A counter that does not fit the thresholds is set to the nearest value that fits. Unlike
/// HAProxy, a server that was up keeps a counter that is not full, and one that was stopping is up
/// also when one failure is enough to take it down: its own clients go on coming to it.
fn health_from(saved: &Saved, rise: u32, fall: u32) -> (bool, u32) {
    let full = rise + fall.max(1) - 1;
    let h = saved.check_health;
    match saved.op_state {
        STOPPED => (false, 0),
        STARTING if rise == 1 => (true, full),
        STARTING if h < 1 || h >= rise => (false, rise.saturating_sub(1)),
        STARTING => (false, h),
        _ if (rise..=full).contains(&h) => (true, h),
        STOPPING => (true, rise),
        _ => (true, full),
    }
}
