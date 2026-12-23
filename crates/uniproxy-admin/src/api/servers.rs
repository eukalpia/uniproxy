//! Servers: `show servers state`, and the controls of one.

use std::sync::Arc;

use uniproxy_api::{AdminState as ApiAdmin, HealthState, ServerControl, ServerState, Weight};
use uniproxy_core::lb::{AdminState, Server};
use uniproxy_core::overview::{Backend, CheckLayer, Overview, server_name};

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
    let layer = layer.filter(|_| srv.checks_enabled() && srv.is_up())?;
    Some(match layer {
        CheckLayer::Four => ("L4OK", HCHK_L4OK),
        CheckLayer::Seven => ("L7OK", HCHK_L7OKD),
    })
}

/// Backends have the numbers they have in `show stat`.
pub(super) fn states(proxies: &[Overview]) -> Vec<ServerState> {
    let (mut out, mut before) = (Vec::new(), 0);
    for p in proxies {
        before += p.max_connections.len();
        for b in &p.backends {
            let servers = b.pool.servers().iter().enumerate();
            out.extend(servers.map(|(k, srv)| state(b, before + b.id.index() + 1, k, srv)));
        }
        before += p.stats.backends();
    }
    out
}

fn state(b: &Backend, id: usize, k: usize, srv: &Server) -> ServerState {
    let check = check_of(b.check, srv);
    ServerState {
        be_id: id as u32,
        be_name: b.name.clone(),
        srv_id: (k + 1) as u32,
        srv_name: server_name(srv, k),
        srv_addr: if srv.is_placed() { srv.addr().ip().to_string() } else { "-".into() },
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
        srv_check_state: match b.check {
            Some(_) if srv.checks_enabled() => CHK_CONFIGURED | CHK_ENABLED,
            Some(_) => CHK_CONFIGURED,
            None => 0,
        },
        srv_port: srv.addr().port(),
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
    fn set_addr(&mut self, _addr: &str, _port: Option<u16>) -> Result<(), String> {
        // `uniproxy_core::lb::Server::addr` is a plain field read on the hot path and keys the
        // idle connections, so it cannot change at runtime without a core change.
        Err("Changing a server address at runtime is not supported yet.\n".into())
    }
    fn set_health(&mut self, st: HealthState) -> Result<(), String> {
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
    fn set_agent_check(&mut self, _enabled: bool) -> Result<(), String> {
        Err(NO_AGENT.into())
    }
    fn set_maxconn(&mut self, value: u32) -> Result<(), String> {
        self.0.set_max_connections(value);
        Ok(())
    }
    fn shutdown_sessions(&mut self) -> Result<(), String> {
        // There is no registry of live sessions per server to shut down.
        Err("Shutting down sessions is not supported yet.\n".into())
    }
}
