//! `to[].check`: what the checks of one server have different from the `health` of its route.

use crate::error::{Diags, Pos};
use crate::model::*;
use crate::syntax::{Kind, Node};
use crate::value;

use super::health::{Named, check_addr, count_at_least_one, named_for_server};
use super::util::{bool_value, fields, text, typed};

const KEYS: &[&str] = &["port", "addr", "tls", "send_proxy", "sni", "every", "timeout", "fastinter", "downinter", "rise", "fall"];

/// `off`, the name of a check of the `checks` section, or a block. Empty is an error: it would do nothing.
pub(super) fn decode_server_check(d: &mut Diags, node: &Node, named: &[Named], http2: bool) -> Option<ServerCheck> {
    if let Kind::Scalar { text, .. } = &node.kind {
        if text == "off" {
            return Some(ServerCheck { off: true, ..ServerCheck::default() });
        }
        let check = named_for_server(d, named, text, node.pos, http2)?;
        let off = !check.enabled;
        return Some(ServerCheck { off, base: (!off).then(|| Box::new(check)), ..ServerCheck::default() });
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
            "port" => set(&mut c.port, typed(d, v, value::parse_port)),
            "addr" => set(&mut c.addr, check_addr(d, v)),
            "tls" => set(&mut c.tls, bool_value(d, v)),
            "send_proxy" => set(&mut c.send_proxy, bool_value(d, v)),
            "sni" => set(&mut c.sni, text(d, v).map(str::to_string)),
            "every" => set(&mut c.every, typed(d, v, value::parse_duration)),
            "timeout" => set(&mut c.timeout, typed(d, v, value::parse_duration)),
            "fastinter" => set(&mut c.fastinter, typed(d, v, value::parse_duration)),
            "downinter" => set(&mut c.downinter, typed(d, v, value::parse_duration)),
            "rise" => set(&mut c.rise, count_at_least_one(d, v, "rise")),
            "fall" => set(&mut c.fall, count_at_least_one(d, v, "fall")),
            _ => false,
        };
    }
    good.then_some(c)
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
        if base.agent.is_some() {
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
