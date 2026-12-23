//! `to[].check`: what the checks of one server have different from the `health` of its route.

use crate::error::{Diags, Pos};
use crate::model::*;
use crate::syntax::{Kind, Node};
use crate::value;

use super::health::{check_addr, count_at_least_one};
use super::util::{bool_value, fields, text, typed};

const KEYS: &[&str] = &["port", "addr", "tls", "send_proxy", "sni", "every", "timeout", "fastinter", "downinter", "rise", "fall"];

/// `off`, or a block. Empty is an error: it would do nothing.
pub(super) fn decode_server_check(d: &mut Diags, node: &Node) -> Option<ServerCheck> {
    if let Kind::Scalar { text, .. } = &node.kind
        && text == "off"
    {
        return Some(ServerCheck { off: true, ..ServerCheck::default() });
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

/// A server's `check` needs checks to change, and a server of its own state.
pub(super) fn check_server_checks(d: &mut Diags, backends: &[Backend], health: &HealthCheck, pos: Pos) -> bool {
    let mut good = true;
    for (i, b) in backends.iter().enumerate().filter(|(_, b)| b.check.as_ref().is_some_and(|c| !c.off)) {
        let wrong = if !health.enabled {
            "проверки выключены (health: off)"
        } else if b.track.is_some() {
            "его состояние берётся у другого сервера (track)"
        } else {
            continue;
        };
        d.err(pos, format!("check у сервера {} в to не действует: {wrong}", i + 1), None);
        good = false;
    }
    good
}
