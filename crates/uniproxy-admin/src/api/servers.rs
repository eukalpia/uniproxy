//! Servers: `show servers state`, and the controls of one.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use uniproxy_addr::Addr;
use uniproxy_api::{AdminState as ApiAdmin, HealthState, ServerConn, ServerConns, ServerControl, ServerState, Weight};
use uniproxy_core::cut::Why;
use uniproxy_core::lb::{AdminState, Server};
use uniproxy_core::overview::{Backend, Overview};

/// `CHK_ST_CONFIGURED`, `CHK_ST_ENABLED` and `CHK_ST_PAUSED`.
const CHK_CONFIGURED: u32 = 2;
const CHK_ENABLED: u32 = 4;
const CHK_PAUSED: u32 = 8;

/// Backends have the numbers they have in `show stat`: the `id` of their proxy.
pub(crate) fn server_states(proxies: &[Overview]) -> Vec<ServerState> {
    let mut out = Vec::new();
    for p in proxies {
        for b in &p.backends {
            out.extend(b.pool.servers().iter().map(|srv| state(b, b.number, srv)));
        }
    }
    out
}

/// Connections in use per server, numbered as `show servers state` numbers them. The caller sets
/// the thread count.
pub(super) fn conns(proxies: &[Overview]) -> ServerConns {
    let mut rows = Vec::new();
    for p in proxies {
        for b in &p.backends {
            for srv in b.pool.servers().iter() {
                let (addr, port) = place(srv);
                rows.push(ServerConn {
                    be_id: b.number,
                    be_name: b.name.clone(),
                    srv_id: srv.id(),
                    srv_name: srv.name().to_owned(),
                    addr,
                    port,
                    used: srv.active(),
                });
            }
        }
    }
    ServerConns { threads: 0, rows }
}

/// The IP address of a server and its port: `-` and 0 for a unix socket and as long as the address
/// is not known.
fn place(srv: &Server) -> (String, u16) {
    match srv.addr() {
        Addr::Ip(a) if srv.is_placed() => (a.ip().to_string(), a.port()),
        _ => ("-".into(), 0),
    }
}

/// `srv_check_state`: configured, enabled, and paused while the server is in maintenance.
fn check_state(srv: &Server) -> u32 {
    if srv.check_layer().is_none() {
        return 0;
    }
    let mut bits = CHK_CONFIGURED;
    if srv.health_switched_on() {
        bits |= CHK_ENABLED;
    }
    if srv.admin_state() == AdminState::Maint && srv.health_switched_on() {
        bits |= CHK_PAUSED;
    }
    bits
}

/// `srv_fqdn`: the host of a server that is given by name; empty for an address or a unix socket.
fn fqdn(srv: &Server) -> String {
    if matches!(srv.addr(), Addr::Unix(_)) {
        return String::new();
    }
    let name = srv.host();
    let host = match name.rsplit_once(':') {
        Some((h, port)) if port.parse::<u16>().is_ok() => h.trim_start_matches('[').trim_end_matches(']'),
        _ => name,
    };
    if host.is_empty() || host.parse::<std::net::IpAddr>().is_ok() { String::new() } else { host.to_owned() }
}

fn state(b: &Backend, be_id: u32, srv: &Server) -> ServerState {
    let (srv_addr, srv_port) = place(srv);
    let (addr, port) = srv.check_place();
    let elsewhere = srv.checks_elsewhere();
    let (check_addr, check_port) = (elsewhere.check_addr.or(addr), elsewhere.check_port.unwrap_or(port));
    ServerState {
        be_id,
        be_name: b.name.clone(),
        srv_id: srv.id(),
        srv_name: srv.name().to_owned(),
        srv_addr,
        srv_op_state: u32::from(srv.op_state()),
        srv_admin_state: u32::from(srv.admin_bits()),
        srv_uweight: u32::from(srv.weight()),
        srv_iweight: u32::from(srv.initial_weight),
        srv_last_change_secs: srv.past().unchanged_for.as_secs(),
        srv_check_status: u32::from(srv.check_status()),
        srv_check_result: u32::from(srv.check_result()),
        srv_check_health: srv.check_health(),
        srv_check_state: check_state(srv),
        srv_agent_state: match srv.agent_configured() {
            true if srv.agent_enabled() => CHK_CONFIGURED | CHK_ENABLED,
            true => CHK_CONFIGURED,
            false => 0,
        },
        srv_fqdn: fqdn(srv),
        srv_port,
        srv_check_port: check_port,
        srv_check_addr: check_addr.map(|a| a.to_string()).unwrap_or_default(),
        srv_use_ssl: u32::from(srv.tls.is_some()),
        srv_agent_addr: elsewhere.agent_addr.map(|a| a.to_string()).unwrap_or_default(),
        srv_agent_port: elsewhere.agent_port.unwrap_or(0),
        ..ServerState::default()
    }
}

pub(crate) struct ServerCtl(pub Arc<Server>);

/// `set server ... weight <p>%`: the share of the initial weight. A percent of any size is
/// clamped, so the caller's check against the largest weight refuses it.
fn weight_percent(initial: u32, percent: u32) -> u32 {
    (u64::from(initial) * u64::from(percent) / 100).min(u64::from(u32::MAX)) as u32
}

impl ServerCtl {
    fn agent_is_asked(&self) -> Result<(), String> {
        let is_asked = self.0.agent_configured() && self.0.agent_enabled();
        if is_asked { Ok(()) } else { Err("agent checks are not enabled on this server.".into()) }
    }
}

impl ServerControl for ServerCtl {
    fn set_admin_state(&mut self, st: ApiAdmin) -> Result<(), String> {
        self.0.set_admin_state(match st {
            ApiAdmin::Ready => AdminState::Ready,
            ApiAdmin::Drain => AdminState::Drain,
            ApiAdmin::Maint => AdminState::Maint,
        });
        Ok(())
    }
    fn set_weight(&mut self, w: Weight) -> Result<(), String> {
        let v = match w {
            Weight::Absolute(v) => v,
            Weight::Percent(p) => weight_percent(u32::from(self.0.initial_weight), p),
        };
        if v > 256 {
            return Err("Weight value is too high.\n".into());
        }
        self.0.set_weight(v as u16);
        Ok(())
    }
    fn weights(&self) -> (u32, u32) {
        (u32::from(self.0.weight()), u32::from(self.0.initial_weight))
    }
    fn set_addr(&mut self, addr: &str, port: Option<u16>) -> Result<String, String> {
        let ip: IpAddr = addr.parse().map_err(|_| format!("Invalid addr '{addr}'"))?;
        let Addr::Ip(now) = self.0.addr() else {
            return Err("This server is a unix socket: its address cannot be changed.".into());
        };
        let placed = self.0.is_placed();
        // A server whose name has no address yet keeps no port of its own: the port must be given.
        let port = match (port, placed) {
            (Some(p), _) => p,
            (None, true) => now.port(),
            (None, false) => return Err("This server has no address yet: give its port with 'port <port>'.".into()),
        };
        let new = SocketAddr::new(ip, port);
        if placed && new == now {
            return Ok("nothing changed".into());
        }
        // The report of `server_set_inetaddr` in HAProxy: what changed, and by whom.
        let mut report = String::new();
        if !placed || now.ip() != new.ip() {
            let from = if placed { now.ip().to_string() } else { "(none)".into() };
            report.push_str(&format!("IP changed from '{from}' to '{ip}'"));
        }
        if placed && now.port() != port {
            if !report.is_empty() {
                report.push_str(", ");
            }
            report.push_str(&format!("port changed from '{}' to '{port}'", now.port()));
        }
        report.push_str(" by 'stats socket command'");
        if self.0.is_name_resolved() {
            // A resolver answers for this name and puts the old address back at its next answer.
            uniproxy_rt::note!("server {} is resolved by name: the address set by the runtime API is replaced by the next answer", self.0.name());
        }
        self.0.move_to(vec![new]);
        Ok(report)
    }
    fn set_health(&mut self, st: HealthState) -> Result<(), String> {
        if self.0.is_tracking() {
            return Err("cannot change health on a tracking server.".into());
        }
        // Stopping is up for those that are meant for the server, and takes no new clients.
        self.0.set_health(st != HealthState::Down, st == HealthState::Stopping);
        Ok(())
    }
    /// `set server <b>/<s> agent up|down`: what the agent's next reply says wins again.
    fn set_agent(&mut self, up: bool) -> Result<(), String> {
        self.agent_is_asked()?;
        self.0.set_agent_up(up);
        Ok(())
    }
    fn set_check_place(&mut self, addr: Option<IpAddr>, port: Option<u16>) -> Result<(), String> {
        if self.0.check_layer().is_none() || !self.0.health_switched_on() {
            return Err("health checks are not enabled on this server".into());
        }
        self.0.send_checks(|to| {
            to.check_addr = addr.or(to.check_addr);
            to.check_port = port.or(to.check_port);
        });
        Ok(())
    }
    fn set_agent_place(&mut self, addr: Option<IpAddr>, port: Option<u16>) -> Result<(), String> {
        self.agent_is_asked()?;
        // (Without a port there is no agent.)
        if port == Some(0) {
            return Err("provided port is invalid".into());
        }
        self.0.send_checks(|to| {
            to.agent_addr = addr.or(to.agent_addr);
            to.agent_port = port.or(to.agent_port);
        });
        Ok(())
    }
    fn set_agent_send(&mut self, text: &str) -> Result<(), String> {
        self.agent_is_asked()?;
        self.0.send_checks(|to| to.agent_send = Some(text.as_bytes().into()));
        Ok(())
    }
    fn set_health_check(&mut self, enabled: bool) -> Result<(), String> {
        self.0.set_checks_enabled(enabled);
        Ok(())
    }
    /// `enable agent` needs an agent check in the configuration, as in HAProxy; `disable agent`
    /// never fails.
    fn set_agent_check(&mut self, enabled: bool) -> Result<(), String> {
        if enabled && !self.0.agent_configured() {
            return Err("Agent was not configured on this server, cannot enable.".into());
        }
        self.0.set_agent_enabled(enabled);
        Ok(())
    }
    fn set_maxconn(&mut self, value: u32) -> Result<(), String> {
        self.0.set_max_connections(value);
        Ok(())
    }
    fn shutdown_sessions(&mut self) -> Result<(), String> {
        self.0.end_sessions(Why::Killed);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::weight_percent;

    #[test]
    fn a_percent_of_the_initial_weight_does_not_overflow() {
        assert_eq!(weight_percent(10, 50), 5);
        assert_eq!(weight_percent(256, 100), 256);
        assert!(weight_percent(256, u32::MAX) > 256);
    }
}
