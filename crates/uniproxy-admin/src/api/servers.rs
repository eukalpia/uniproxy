//! Servers: `show servers state`, and the controls of one.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use uniproxy_addr::Addr;
use uniproxy_api::{AdminState as ApiAdmin, HealthState, ServerConn, ServerConns, ServerControl, ServerState, Weight};
use uniproxy_core::cut::Why;
use uniproxy_core::lb::{AdminState, Server};
use uniproxy_core::overview::{Backend, CheckLayer, Overview};

/// HAProxy's check codes for the states a server can show here (`check.c`, `HCHK_STATUS_*`):
/// L4OK is 6, L7OK (a layer-7 check that passed) is 15.
const HCHK_L4OK: u32 = 6;
const HCHK_L7OKD: u32 = 15;
/// `CHK_RES_PASSED`.
const CHK_RES_PASSED: u32 = 3;
/// `CHK_ST_CONFIGURED` and `CHK_ST_ENABLED`.
const CHK_CONFIGURED: u32 = 2;
const CHK_ENABLED: u32 = 4;

/// The check status of a server whose proxy runs health checks, whose checks are enabled, and
/// which is up: `L4OK` for a connection, `L7OK` for a check with an answer. The runtime keeps no
/// record of the last probe's result, so this reports the state the probes maintain, not one
/// probe's outcome. Down servers and proxies without checks report no status.
pub(super) fn check_of(layer: Option<CheckLayer>, srv: &Server) -> Option<(&'static str, u32)> {
    let layer = layer.filter(|_| srv.is_checked() && srv.checks_enabled() && srv.is_up())?;
    Some(match layer {
        CheckLayer::Four => ("L4OK", HCHK_L4OK),
        CheckLayer::Seven => ("L7OK", HCHK_L7OKD),
    })
}

/// Backends have the numbers they have in `show stat`.
pub(super) fn states(proxies: &[Overview]) -> Vec<ServerState> {
    let (mut out, mut before) = (Vec::new(), 0);
    for p in proxies {
        before += p.frontends.len();
        for b in &p.backends {
            let servers = b.pool.servers().iter().enumerate();
            out.extend(servers.map(|(k, srv)| state(b, before + b.id.index() + 1, k, srv)));
        }
        before += p.stats.backends();
    }
    out
}

/// Connections in use per server, numbered as `show servers state` numbers them. The caller sets
/// the thread count.
pub(super) fn conns(proxies: &[Overview]) -> ServerConns {
    let (mut rows, mut before) = (Vec::new(), 0);
    for p in proxies {
        before += p.frontends.len();
        for b in &p.backends {
            for (k, srv) in b.pool.servers().iter().enumerate() {
                let (addr, port) = place(srv);
                rows.push(ServerConn {
                    be_id: (before + b.id.index() + 1) as u32,
                    be_name: b.name.clone(),
                    srv_id: (k + 1) as u32,
                    srv_name: srv.name().to_owned(),
                    addr,
                    port,
                    used: srv.active(),
                });
            }
        }
        before += p.stats.backends();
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

fn state(b: &Backend, id: usize, k: usize, srv: &Server) -> ServerState {
    let (srv_addr, srv_port) = place(srv);
    let check = check_of(b.check, srv);
    ServerState {
        be_id: id as u32,
        be_name: b.name.clone(),
        srv_id: (k + 1) as u32,
        srv_name: srv.name().to_owned(),
        srv_addr,
        srv_op_state: if srv.is_up() { 2 } else { 0 },
        srv_admin_state: match srv.admin_state() {
            AdminState::Ready => 0,
            AdminState::Drain => 8,
            AdminState::Maint => 1,
        },
        srv_uweight: u32::from(srv.weight()),
        srv_iweight: u32::from(srv.initial_weight),
        srv_last_change_secs: srv.past().unchanged_for.as_secs(),
        srv_check_status: check.map_or(0, |(_, code)| code),
        srv_check_result: check.map_or(0, |_| CHK_RES_PASSED),
        srv_check_state: match srv.is_checked() {
            true if srv.checks_enabled() => CHK_CONFIGURED | CHK_ENABLED,
            true => CHK_CONFIGURED,
            false => 0,
        },
        srv_port,
        srv_use_ssl: u32::from(srv.tls.is_some()),
        ..ServerState::default()
    }
}

const NO_AGENT: &str = "Agent checks are not supported yet.\n";

pub(super) struct ServerCtl(pub Arc<Server>);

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
            Weight::Percent(p) => u32::from(self.0.initial_weight) * p / 100,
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
        self.0.set_up(matches!(st, HealthState::Up));
        Ok(())
    }
    fn set_agent(&mut self, _up: bool) -> Result<(), String> {
        Err(NO_AGENT.into())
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
