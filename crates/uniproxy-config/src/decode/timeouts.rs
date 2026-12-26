//! Блоки `timeouts` для HTTP и TCP.

use std::time::Duration;

use crate::error::Diags;
use crate::model::*;
use crate::syntax::{Entry, Node};
use crate::value;

use super::util::{bool_value, fields, get, typed};

const HTTP_TIMEOUT_KEYS: &[&str] = &["connect", "request", "idle", "client", "queue", "tarpit", "tunnel", "client_fin", "server_fin", "client_independent", "server_independent"];
const TCP_TIMEOUT_KEYS: &[&str] = &["connect", "idle", "client", "queue", "client_fin", "server_fin", "client_independent", "server_independent"];
const TCP_ROUTE_TIMEOUT_KEYS: &[&str] = &["connect", "idle", "queue", "server_fin", "server_independent"];

pub(super) fn default_timeouts() -> Timeouts {
    Timeouts::default()
}

pub(super) fn default_tcp_timeouts() -> TcpTimeouts {
    TcpTimeouts { connect: Duration::from_secs(5), idle: Duration::from_secs(60), queue: Duration::from_secs(5), server_fin: None, server_independent: false }
}

pub(super) fn default_client_timeouts() -> TcpClientTimeouts {
    TcpClientTimeouts { idle: Duration::from_secs(60), client: None, client_fin: None, client_independent: false }
}

pub(super) fn decode_http_timeouts(d: &mut Diags, node: &Node) -> Option<Timeouts> {
    let entries = fields(d, node, HTTP_TIMEOUT_KEYS)?;
    let mut t = default_timeouts();
    let optional = [("client", &mut t.client), ("tunnel", &mut t.tunnel), ("client_fin", &mut t.client_fin), ("server_fin", &mut t.server_fin)];
    let mut ok = decode_optional(d, entries, optional);
    ok &= decode_flags(d, entries, [("client_independent", &mut t.client_independent), ("server_independent", &mut t.server_independent)]);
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

/// `false`: one of them is wrong.
fn decode_flags<const N: usize>(d: &mut Diags, entries: &[Entry], slots: [(&str, &mut bool); N]) -> bool {
    let mut ok = true;
    for (key, slot) in slots {
        if let Some(e) = get(entries, key) {
            match bool_value(d, &e.value) {
                Some(on) => *slot = on,
                None => ok = false,
            }
        }
    }
    ok
}

/// `timeouts` of a listener: the client keys and the server keys. `idle` is the silence of both
/// sides unless the server side is set in a route.
pub(super) fn decode_tcp_timeouts(d: &mut Diags, node: &Node) -> Option<(TcpTimeouts, TcpClientTimeouts)> {
    let entries = fields(d, node, TCP_TIMEOUT_KEYS)?;
    let mut t = default_tcp_timeouts();
    let mut c = default_client_timeouts();
    let mut ok = decode_optional(d, entries, [("server_fin", &mut t.server_fin), ("client", &mut c.client), ("client_fin", &mut c.client_fin)]);
    ok &= decode_flags(d, entries, [("client_independent", &mut c.client_independent), ("server_independent", &mut t.server_independent)]);
    for (key, slot) in [("connect", &mut t.connect), ("queue", &mut t.queue)] {
        if let Some(e) = get(entries, key) {
            match typed(d, &e.value, value::parse_duration) {
                Some(v) => *slot = v,
                None => ok = false,
            }
        }
    }
    if let Some(e) = get(entries, "idle") {
        match typed(d, &e.value, value::parse_duration) {
            Some(v) => {
                t.idle = v;
                c.idle = v;
            }
            None => ok = false,
        }
    }
    ok.then_some((t, c))
}

/// `timeouts` of a route: the server keys only. The others are the listener's and are an error here.
pub(super) fn decode_route_timeouts(d: &mut Diags, node: &Node, base: &TcpTimeouts) -> Option<TcpTimeouts> {
    let entries = fields(d, node, TCP_ROUTE_TIMEOUT_KEYS)?;
    let mut t = base.clone();
    let mut ok = decode_optional(d, entries, [("server_fin", &mut t.server_fin)]);
    ok &= decode_flags(d, entries, [("server_independent", &mut t.server_independent)]);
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
