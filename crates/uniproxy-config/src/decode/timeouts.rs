//! Блоки `timeouts` для HTTP и TCP.

use std::time::Duration;

use crate::error::Diags;
use crate::model::*;
use crate::syntax::{Entry, Node};
use crate::value;

use super::util::{fields, get, typed};

const HTTP_TIMEOUT_KEYS: &[&str] = &["connect", "request", "idle", "client", "queue", "tarpit", "tunnel", "client_fin", "server_fin"];
const TCP_TIMEOUT_KEYS: &[&str] = &["connect", "idle", "client", "queue", "client_fin", "server_fin"];

pub(super) fn default_timeouts() -> Timeouts {
    Timeouts::default()
}

pub(super) fn default_tcp_timeouts() -> TcpTimeouts {
    TcpTimeouts {
        connect: Duration::from_secs(5),
        idle: Duration::from_secs(60),
        client: None,
        client_fin: None,
        server_fin: None,
        queue: Duration::from_secs(5),
    }
}

pub(super) fn decode_http_timeouts(d: &mut Diags, node: &Node) -> Option<Timeouts> {
    let entries = fields(d, node, HTTP_TIMEOUT_KEYS)?;
    let mut t = default_timeouts();
    let optional = [("client", &mut t.client), ("tunnel", &mut t.tunnel), ("client_fin", &mut t.client_fin), ("server_fin", &mut t.server_fin)];
    let mut ok = decode_optional(d, entries, optional);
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

/// The timeouts that follow another one when they are not set. `false`: one of them is wrong.
fn decode_optional<const N: usize>(d: &mut Diags, entries: &[Entry], slots: [(&str, &mut Option<Duration>); N]) -> bool {
    let mut ok = true;
    for (key, slot) in slots {
        if let Some(e) = get(entries, key) {
            *slot = typed(d, &e.value, value::parse_duration);
            ok &= slot.is_some();
        }
    }
    ok
}

pub(super) fn decode_tcp_timeouts(d: &mut Diags, node: &Node) -> Option<TcpTimeouts> {
    let entries = fields(d, node, TCP_TIMEOUT_KEYS)?;
    let mut t = default_tcp_timeouts();
    let mut ok = decode_optional(d, entries, [("client", &mut t.client), ("client_fin", &mut t.client_fin), ("server_fin", &mut t.server_fin)]);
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
