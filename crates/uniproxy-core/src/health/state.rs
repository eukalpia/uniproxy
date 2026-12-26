//! The health counter of a server and the log lines of a check (HAProxy `check.c`): how a result
//! moves the state, how long the next check waits, and what the operator reads.

use std::time::Duration;

use uniproxy_config::model::InitState;

use super::CheckParams;
use crate::lb::Server;

/// `node=` of the state header (HAProxy `global.node`); set once when the proxy starts.
static NODE: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// Sets the node name that the state headers carry. Only the first call counts.
pub fn set_node(name: &str) {
    let _ = NODE.set(name.to_string());
}

/// The value of `X-Haproxy-Server-State` (HAProxy `httpchk_build_status_header`): the state with
/// its counter, the address, the port, the backend and server names, the node, the weight and
/// sessions against those of the usable servers of its pool, its queue, and the throttle of a
/// slowstart.
pub(super) fn state_header(server: &Server, p: &CheckParams, (up, health): (bool, u32)) -> String {
    let full = p.rise + p.fall.max(1) - 1;
    // HAProxy counts in signed numbers here: the first of the counter of a server that is coming up
    // is 0 - rise + 1, below zero for a rise above one.
    let going_up = |h: u32| i64::from(h) - i64::from(p.rise) + 1;
    let state = if server.is_stopping() {
        // A stopping server is not down: HAProxy says NOLB in place of UP.
        if health == full { "NOLB".to_string() } else { format!("NOLB {}/{}", going_up(health), p.fall) }
    } else {
        match (up, health) {
            (true, h) if h == full => "UP".to_string(),
            (true, h) => format!("UP {}/{}", going_up(h), p.fall),
            (false, 0) => "DOWN".to_string(),
            (false, h) => format!("DOWN {h}/{}", p.rise),
        }
    };
    let (address, port) = match server.addr() {
        uniproxy_addr::Addr::Ip(sa) => (sa.ip().to_string(), sa.port().to_string()),
        other => (other.to_string(), String::new()),
    };
    // HAProxy's backend totals: the weight of the servers that take clients, and the sessions of all.
    let (weight_total, sessions_total) = match server.pool() {
        Some(pool) => {
            let servers = pool.servers();
            let total = servers.iter().filter(|s| s.usable()).map(|s| u32::from(s.effective_weight())).sum();
            (total, servers.iter().map(|s| s.active()).sum())
        }
        None => (u32::from(server.effective_weight()), server.active()),
    };
    let throttle = server.slowstart_percent().map_or(String::new(), |t| format!("; throttle={t}%"));
    let name = match &p.backend {
        Some(backend) => format!("{backend}/{}", server.name()),
        None => server.name().to_string(),
    };
    let node = NODE.get().map_or(String::new(), |n| format!("; node={n}"));
    format!(
        "{state}; address={address}; port={port}; name={name}{node}; weight={}/{weight_total}; scur={}/{sessions_total}; qcur={}{throttle}",
        server.effective_weight(),
        server.active(),
        server.queued(),
    )
}

/// Health state before the first check: `(up, counter)`.
pub fn initial_state(init: InitState, rise: u32, fall: u32) -> (bool, u32) {
    let full = rise + fall.max(1) - 1;
    match init {
        InitState::Up => (true, rise),
        InitState::FullyUp => (true, full),
        InitState::Down => (false, rise.saturating_sub(1)),
        InitState::FullyDown => (false, 0),
    }
}

/// Time until the next check, from the state after the last one (HAProxy `srv_getinter`).
pub fn next_interval(p: &CheckParams, up: bool, health: u32) -> Duration {
    let full = p.rise + p.fall.max(1) - 1;
    if up && health == full {
        p.every
    } else if !up && health == 0 {
        p.downinter.unwrap_or(p.every)
    } else {
        p.fastinter.unwrap_or(p.every)
    }
}

/// Counter after a check result, and whether the state flips: `(up, counter, changed)`. As in HAProxy
/// only results in a row count: one success makes a server that is up as well as it can be.
pub fn step_state(up: bool, health: u32, rise: u32, fall: u32, ok: bool) -> (bool, u32, bool) {
    let full = rise + fall.max(1) - 1;
    if ok {
        match (health + 1).min(full) {
            enough if up || enough >= rise => (true, full, !up),
            health => (false, health, false),
        }
    } else {
        let health = health.saturating_sub(1);
        if up && health < rise {
            return (false, 0, true);
        }
        (up, health, false)
    }
}

/// HAProxy's `status: n/m UP|DOWN` part of a check log line.
fn status_part(health: u32, rise: u32, fall: u32) -> String {
    let up = health >= rise;
    let (n, m) = if up { (health - rise + 1, fall) } else { (health, rise) };
    format!("status: {n}/{m} {}", if up { "UP" } else { "DOWN" })
}

/// Log line for a failed check (`option log-health-checks`).
pub fn failure_line(addr: &str, reason: &str, took: Duration, health: u32, rise: u32, fall: u32) -> String {
    format!(
        "Health check for server {addr} failed, reason: {reason}, check duration: {}ms, {}",
        took.as_millis(),
        status_part(health, rise, fall)
    )
}

/// Log line for a successful check after failures (`option log-health-checks`).
pub fn success_line(addr: &str, took: Duration, health: u32, rise: u32, fall: u32) -> String {
    format!(
        "Health check for server {addr} succeeded, reason: passed, check duration: {}ms, {}",
        took.as_millis(),
        status_part(health, rise, fall)
    )
}

