//! Блоки `timeouts` для HTTP и TCP.

use std::time::Duration;

use crate::error::Diags;
use crate::model::*;
use crate::syntax::Node;
use crate::value;

use super::util::{fields, get, typed};

const HTTP_TIMEOUT_KEYS: &[&str] = &["connect", "request", "idle", "queue", "tarpit", "tunnel"];
const TCP_TIMEOUT_KEYS: &[&str] = &["connect", "idle", "queue"];

pub(super) fn default_timeouts() -> Timeouts {
    Timeouts::default()
}

pub(super) fn default_tcp_timeouts() -> TcpTimeouts {
    TcpTimeouts {
        connect: Duration::from_secs(5),
        idle: Duration::from_secs(60),
        queue: Duration::from_secs(5),
    }
}

pub(super) fn decode_http_timeouts(d: &mut Diags, node: &Node) -> Option<Timeouts> {
    let entries = fields(d, node, HTTP_TIMEOUT_KEYS)?;
    let mut t = default_timeouts();
    let mut ok = true;
    if let Some(e) = get(entries, "tunnel") {
        t.tunnel = typed(d, &e.value, value::parse_duration);
        ok = t.tunnel.is_some();
    }
    for (key, slot) in [
        ("connect", &mut t.connect),
        ("request", &mut t.request),
        ("idle", &mut t.idle),
        ("queue", &mut t.queue),
        ("tarpit", &mut t.tarpit),
    ] {
        if let Some(e) = get(entries, key) {
            match typed(d, &e.value, value::parse_duration) {
                Some(v) => *slot = v,
                None => ok = false,
            }
        }
    }
    ok.then_some(t)
}

pub(super) fn decode_tcp_timeouts(d: &mut Diags, node: &Node) -> Option<TcpTimeouts> {
    let entries = fields(d, node, TCP_TIMEOUT_KEYS)?;
    let mut t = default_tcp_timeouts();
    let mut ok = true;
    for (key, slot) in [("connect", &mut t.connect), ("idle", &mut t.idle), ("queue", &mut t.queue)] {
        if let Some(e) = get(entries, key) {
            match typed(d, &e.value, value::parse_duration) {
                Some(v) => *slot = v,
                None => ok = false,
            }
        }
    }
    ok.then_some(t)
}
