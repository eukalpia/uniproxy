//! The health counter of a server and the log lines of a check (HAProxy `check.c`): how a result
//! moves the state, how long the next check waits, and what the operator reads.

use std::time::Duration;

use uniproxy_config::model::InitState;

use super::CheckParams;
use crate::lb::Server;

/// The value of `X-Haproxy-Server-State` (HAProxy `httpchk_build_status_header`): the state with
/// its counter, the address, the port and the server's name. HAProxy's node, weight and
/// connection counts are not in it.
pub(super) fn state_header(server: &Server, p: &CheckParams, (up, health): (bool, u32)) -> String {
    let full = p.rise + p.fall.max(1) - 1;
    let state = match (up, health) {
        (true, h) if h == full => "UP".to_string(),
        (true, h) => format!("UP {}/{}", h.saturating_sub(p.rise) + 1, p.fall),
        (false, 0) => "DOWN".to_string(),
        (false, h) => format!("DOWN {h}/{}", p.rise),
    };
    let (address, port) = match server.addr() {
        uniproxy_addr::Addr::Ip(sa) => (sa.ip().to_string(), sa.port().to_string()),
        other => (other.to_string(), String::new()),
    };
    format!("{state}; address={address}; port={port}; name={}", server.name())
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

/// Counter after a check result, and whether the state flips: `(up, counter, changed)`.
pub fn step_state(up: bool, health: u32, rise: u32, fall: u32, ok: bool) -> (bool, u32, bool) {
    let full = rise + fall.max(1) - 1;
    if ok {
        let health = (health + 1).min(full);
        if !up && health >= rise {
            return (true, full, true);
        }
        (up, health, false)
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

