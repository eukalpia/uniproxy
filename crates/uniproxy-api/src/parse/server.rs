//! Server commands: `set server`, `disable|enable server`, `set weight`, `get weight`.

use std::net::IpAddr;

use super::{invalid, server_ref};
use crate::command::{AdminState, Command, HealthState, ServerCmd, ServerRef, Weight};

pub(super) fn parse_set_server(target: &str, attr: &str, rest: &[&str]) -> Command {
    let target = match parse_target(target) {
        Ok(t) => t,
        Err(e) => return e,
    };
    match (attr, rest) {
        ("state", [state]) => match *state {
            "ready" => Command::Server(ServerCmd::State {
                target,
                state: AdminState::Ready,
            }),
            "drain" => Command::Server(ServerCmd::State {
                target,
                state: AdminState::Drain,
            }),
            "maint" => Command::Server(ServerCmd::State {
                target,
                state: AdminState::Maint,
            }),
            _ => invalid("'set server <srv> state' expects 'ready', 'drain' and 'maint'."),
        },
        ("state", _) => invalid("'set server <srv> state' expects 'ready', 'drain' and 'maint'."),
        ("weight", [w]) => match parse_weight(w) {
            Ok(weight) => Command::Server(ServerCmd::Weight { target, weight }),
            Err(e) => e,
        },
        ("weight", _) => invalid("'set server <srv> weight' expects <weight>[%]."),
        ("addr", [addr]) => match addr.parse::<IpAddr>() {
            Ok(_) => Command::Server(ServerCmd::Addr {
                target,
                addr: (*addr).to_string(),
                port: None,
            }),
            Err(_) => invalid("set server <b>/<s> addr requires an address and optionally a port."),
        },
        ("addr", [addr, "port", port]) => match (addr.parse::<IpAddr>(), port.parse::<u16>()) {
            (Ok(_), Ok(p)) if p > 0 => Command::Server(ServerCmd::Addr {
                target,
                addr: (*addr).to_string(),
                port: Some(p),
            }),
            _ => invalid("set server <b>/<s> addr requires an address and optionally a port."),
        },
        ("addr", _) => {
            invalid("set server <b>/<s> addr requires an address and optionally a port.")
        }
        ("health", [state]) => match *state {
            "up" => Command::Server(ServerCmd::Health {
                target,
                state: HealthState::Up,
            }),
            "stopping" => Command::Server(ServerCmd::Health {
                target,
                state: HealthState::Stopping,
            }),
            "down" => Command::Server(ServerCmd::Health {
                target,
                state: HealthState::Down,
            }),
            _ => invalid("'set server <srv> health' expects 'up', 'stopping', or 'down'."),
        },
        ("agent", [state]) => match *state {
            "up" => Command::Server(ServerCmd::Agent { target, up: true }),
            "down" => Command::Server(ServerCmd::Agent { target, up: false }),
            _ => invalid("'set server <srv> agent' expects 'up' or 'down'."),
        },
        ("check-addr" | "agent-addr" | "check-port" | "agent-port", words) => match place(attr, words) {
            Ok((addr, port)) if attr.starts_with("check") => Command::Server(ServerCmd::CheckPlace { target, addr, port }),
            Ok((addr, port)) => Command::Server(ServerCmd::AgentPlace { target, addr, port }),
            Err(why) => why,
        },
        ("agent-send", words) => Command::Server(ServerCmd::AgentSend { target, text: words.join(" ") }),
        ("fqdn" | "ssl" | "name", _) => Command::Unsupported { name: format!("set server {attr}") },
        _ => invalid(
            "usage: set server <backend>/<server> addr | agent | agent-addr | agent-port | agent-send | check-addr | check-port | health | state | weight",
        ),
    }
}

/// `<ip> [port <port>]` of `check-addr` and `agent-addr`, `<port>` of `check-port` and `agent-port`.
fn place(attr: &str, words: &[&str]) -> Result<(Option<IpAddr>, Option<u16>), Command> {
    let port = |word: &str| match word.parse::<i64>() {
        Ok(n) => u16::try_from(n).map(Some).map_err(|_| invalid("provided port is invalid")),
        Err(_) => Err(invalid("provided port is not an integer")),
    };
    match (attr.ends_with("-port"), words) {
        (true, [word]) => Ok((None, port(word)?)),
        (true, _) => Err(invalid(format!("set server <b>/<s> {attr} requires a port."))),
        (false, [addr, rest @ ..]) if matches!(rest, [] | ["port", _]) => {
            let ip = addr.parse().map_err(|_| invalid(format!("invalid addr '{addr}'")))?;
            Ok((Some(ip), rest.get(1).map_or(Ok(None), |word| port(word))?))
        }
        (false, _) => Err(invalid(format!("set server <b>/<s> {attr} requires an address and optionally a port."))),
    }
}

pub(super) fn server_toggle_state(target: &str, state: AdminState) -> Command {
    match parse_target(target) {
        Ok(target) => Command::Server(ServerCmd::State { target, state }),
        Err(e) => e,
    }
}

pub(super) fn health_toggle(target: &str, enabled: bool) -> Command {
    match parse_target(target) {
        Ok(target) => Command::Server(ServerCmd::HealthCheck { target, enabled }),
        Err(e) => e,
    }
}

pub(super) fn agent_toggle(target: &str, enabled: bool) -> Command {
    match parse_target(target) {
        Ok(target) => Command::Server(ServerCmd::AgentCheck { target, enabled }),
        Err(e) => e,
    }
}

pub(super) fn server_weight(target: &str, weight: &str) -> Command {
    let target = match parse_target(target) {
        Ok(t) => t,
        Err(e) => return e,
    };
    match parse_weight(weight) {
        Ok(weight) => Command::Server(ServerCmd::Weight { target, weight }),
        Err(e) => e,
    }
}

/// `<backend>/<server>`, both parts non-empty.
pub(super) fn parse_target(s: &str) -> Result<ServerRef, Command> {
    server_ref(s).ok_or_else(|| invalid("Require 'backend/server'."))
}

/// Weight syntax of `server.c` (`server_parse_weight_change_request`): an optional sign and digits
/// (strtol), then either `%` (relative, must not be negative) or nothing (absolute, 0..=256).
pub(super) fn parse_weight(s: &str) -> Result<Weight, Command> {
    if s.is_empty() {
        return Err(invalid("Require <weight> or <weight%>."));
    }
    let (neg, digits_start) = match s.as_bytes()[0] {
        b'-' => (true, 1),
        b'+' => (false, 1),
        _ => (false, 0),
    };
    let digit_len = s[digits_start..]
        .bytes()
        .take_while(u8::is_ascii_digit)
        .count();
    if digit_len == 0 {
        return Err(invalid("Empty weight string empty or preceded by garbage"));
    }
    let end = digits_start + digit_len;
    let value: i64 = s[digits_start..end].parse::<i64>().unwrap_or(i64::MAX);
    let value = if neg { -value } else { value };
    let rest = &s[end..];

    if rest == "%" {
        if value < 0 {
            return Err(invalid("Relative weight must be positive."));
        }
        return Ok(Weight::Percent(
            u32::try_from(value.min(i64::from(u32::MAX))).unwrap_or(u32::MAX),
        ));
    }
    if !(0..=256).contains(&value) {
        return Err(invalid(
            "Absolute weight can only be between 0 and 256 inclusive.",
        ));
    }
    if !rest.is_empty() {
        return Err(invalid("Trailing garbage in weight string"));
    }
    Ok(Weight::Absolute(value as u32))
}
