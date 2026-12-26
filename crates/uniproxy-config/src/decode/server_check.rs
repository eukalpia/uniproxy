//! `to[].check`: what the checks of one server have different from the `health` of its route.

use crate::error::{Diags, Pos};
use crate::model::*;
use crate::syntax::{Kind, Node};
use crate::value;

use super::check_rules::decode_agent;
use super::health::{Named, check_addr, count_at_least_one, decode_init_state, decode_observe, decode_on_error, named_for_server};
use super::util::{bool_value, fields, text, typed};

const KEYS: &[&str] = &[
    "use",
    "port",
    "addr",
    "tls",
    "send_proxy",
    "socks4",
    "sni",
    "every",
    "timeout",
    "fastinter",
    "downinter",
    "rise",
    "fall",
    "observe",
    "h2",
    "alpn",
    "reuse",
    "error_limit",
    "on_error",
    "init_state",
    "agent",
];

/// `off`, the name of a check of the `checks` section, or a block. Empty is an error: it would do nothing.
pub(super) fn decode_server_check(d: &mut Diags, node: &Node, named: &[Named], http2: bool) -> Option<ServerCheck> {
    if let Kind::Scalar { text, .. } = &node.kind {
        if text == "off" {
            return Some(ServerCheck { off: true, ..ServerCheck::default() });
        }
        let check = named_for_server(d, named, text, node.pos, http2)?;
        let off = !check.enabled;
        let base_name = (!off).then(|| text.clone());
        return Some(ServerCheck { off, base: (!off).then(|| Box::new(check)), base_name, ..ServerCheck::default() });
    }
    let entries = fields(d, node, KEYS)?;
    if entries.is_empty() {
        d.err(node.pos, "check сервера пуст", Some(format!("допустимо: off или блок с полями {}", KEYS.join(", "))));
        return None;
    }
    let mut c = ServerCheck::default();
    let mut good = true;
    for e in entries {
        let v = &e.value;
        good &= match e.key.as_str() {
            "use" => use_named(d, &mut c, v, named, http2),
            "port" => set(&mut c.port, typed(d, v, value::parse_port)),
            "addr" => set(&mut c.addr, check_addr(d, v)),
            "tls" => set(&mut c.tls, bool_value(d, v)),
            "send_proxy" => set(&mut c.send_proxy, bool_value(d, v)),
            "socks4" => set(&mut c.socks4, bool_value(d, v)),
            "sni" => set(&mut c.sni, text(d, v).map(str::to_string)),
            "every" => set(&mut c.every, typed(d, v, value::parse_duration)),
            "timeout" => set(&mut c.timeout, typed(d, v, value::parse_duration)),
            "fastinter" => set(&mut c.fastinter, typed(d, v, value::parse_duration)),
            "downinter" => set(&mut c.downinter, typed(d, v, value::parse_duration)),
            "rise" => set(&mut c.rise, count_at_least_one(d, v, "rise")),
            "fall" => set(&mut c.fall, count_at_least_one(d, v, "fall")),
            "observe" => observe_of_server(d, &mut c, v),
            "error_limit" => set(&mut c.error_limit, count_at_least_one(d, v, "error_limit")),
            "h2" => set(&mut c.h2, bool_value(d, v)),
            "alpn" => set(&mut c.alpn, super::health_links::alpn(d, v)),
            "reuse" => set(&mut c.reuse, bool_value(d, v)),
            "on_error" => set(&mut c.on_error, decode_on_error(d, v)),
            "init_state" => set(&mut c.init_state, decode_init_state(d, v)),
            "agent" => agent_of_server(d, &mut c, v),
            _ => false,
        };
    }
    good.then_some(c)
}

/// `observe: layer4`, `layer7` or `off` at a server. Whether there are HTTP responses to look at,
/// the listener or the route knows ([`check_server_checks`]).
fn observe_of_server(d: &mut Diags, c: &mut ServerCheck, v: &Node) -> bool {
    if let Kind::Scalar { text, .. } = &v.kind
        && text == "off"
    {
        c.observe = Some(None);
        return true;
    }
    match decode_observe(d, v, false) {
        Ok(mode) => set(&mut c.observe, Some(mode)),
        Err(()) => false,
    }
}

/// `agent: off` (`no-agent-check`) or an agent block of this server.
fn agent_of_server(d: &mut Diags, c: &mut ServerCheck, v: &Node) -> bool {
    if let Kind::Scalar { text, .. } = &v.kind
        && text == "off"
    {
        c.agent = Some(None);
        return true;
    }
    match decode_agent(d, v) {
        Some(a) => set(&mut c.agent, Some(Some(a))),
        None => false,
    }
}

/// `use: NAME` in a block: the check of `checks` that the block refines.
fn use_named(d: &mut Diags, c: &mut ServerCheck, v: &Node, named: &[Named], http2: bool) -> bool {
    let Some(name) = text(d, v).map(str::to_string) else { return false };
    let Some(check) = named_for_server(d, named, &name, v.pos, http2) else { return false };
    if !check.enabled {
        d.err(v.pos, format!("проверка \"{name}\" выключена: в check сервера её не взять; для «не проверять» напишите off"), None);
        return false;
    }
    c.base = Some(Box::new(check));
    c.base_name = Some(name);
    true
}

/// Whether there is a value to set.
fn set<T>(to: &mut Option<T>, value: Option<T>) -> bool {
    *to = value;
    to.is_some()
}

/// Checks of a unix socket that go elsewhere: nothing is "next to it", so both the address and the
/// port have to be known.
fn check_unix_servers(d: &mut Diags, backends: &[Backend], health: &HealthCheck, pos: Pos) -> bool {
    let of_unix = backends.iter().filter(|b| matches!(b.addr, Address::Unix(_)) && b.track.is_none());
    let mut good = true;
    for b in of_unix {
        let own = b.check.clone().unwrap_or_default();
        let base = own.base.as_deref().unwrap_or(health);
        let half = own.port.or(base.port).is_some() != own.addr.or(base.addr).is_some();
        if half && base.enabled && !own.off {
            d.err(pos, format!("проверка сервера {} в другом месте: нужны и addr, и port", b.addr), None);
            good = false;
        }
        // An agent on the server's address needs that address; `agent-addr` gives another one.
        let agent = match &own.agent {
            Some(a) => a.as_ref(),
            None => base.agent.as_ref(),
        };
        if agent.is_some_and(|a| a.addr.is_none()) {
            d.err(pos, format!("health.agent спрашивает порт на адресе сервера, а у {} его нет", b.addr), None);
            good = false;
        }
    }
    good
}

/// A server's `check` needs checks to change, and a server of its own state.
pub(super) fn check_server_checks(d: &mut Diags, backends: &[Backend], health: &HealthCheck, pos: Pos) -> bool {
    let mut good = check_unix_servers(d, backends, health, pos);
    for (i, b) in backends.iter().enumerate().filter(|(_, b)| b.check.as_ref().is_some_and(|c| !c.off)) {
        // A server with a named check of its own is checked whatever the route says.
        let own_check = b.check.as_ref().is_some_and(|c| c.base.is_some());
        let wrong = if b.track.is_some() {
            "его состояние берётся у другого сервера (track)"
        } else if !health.enabled && !own_check {
            "проверки выключены (health: off)"
        } else {
            continue;
        };
        d.err(pos, format!("check у сервера {} в to не действует: {wrong}", i + 1), None);
        good = false;
    }
    good
}
