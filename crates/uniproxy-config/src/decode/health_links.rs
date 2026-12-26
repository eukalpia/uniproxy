//! `health.then`: the following connections of a check. Each item is a `connect` and the probe
//! keys of the check, which decode as the check's own keys do.

use crate::error::Diags;
use crate::model::*;
use crate::syntax::{Entry, Kind, Node};
use crate::value;

use super::check_rules::{decode_expect, decode_tcp_steps, decode_vars};
use super::health::{check_addr, decode_body, decode_check_headers, decode_method, path_plain};
use super::util::{LIST_MSG, block, bool_value, fields, get, has_ctl, null_error, text, typed};

/// Keys of `connect`: the parameters of one connection (HAProxy `tcp-check connect`).
const CONNECT_KEYS: &[&str] = &["default", "port", "port_expr", "addr", "ssl", "sni", "alpn", "send_proxy", "socks4", "comment"];
/// Keys of an HTTP request. They need the kind `http`, and a `path` or `path_fmt` to make a request.
const HTTP_PROBE_KEYS: &[&str] = &["path", "path_fmt", "method", "host", "headers", "expect", "disable_on_404", "body", "body_fmt", "vars", "send_state", "version", "send_comment"];
/// Every probe key of an item: the request or the steps of its connection.
const PROBE_KEYS: &[&str] = &[
    "path", "path_fmt", "method", "host", "headers", "expect", "disable_on_404", "body", "body_fmt", "vars", "send_state", "h2", "tcp", "version", "send_comment",
];
/// Keys of the whole check, set once at the top of `health`.
const WHOLE_KEYS: &[&str] = &[
    "every", "timeout", "rise", "fall", "fastinter", "downinter", "init_state", "log_checks", "observe", "error_limit", "on_error", "tls", "type", "agent", "user", "mysql", "service", "reuse",
];
/// Parameters of `connect` that someone may write at the top of an item by mistake.
const CONNECT_ONLY: &[&str] = &["port", "port_expr", "addr", "sni", "alpn", "send_proxy", "socks4"];
/// HAProxy's `tcp-check connect` parameters this does not have.
const UNSUPPORTED: &[&str] = &["proto", "linger"];

/// `then` of a check of kind `kind`: the list of its following connections, in order.
pub(super) fn decode_links(d: &mut Diags, entries: &[Entry], kind: &CheckKind) -> Vec<CheckLink> {
    let Some(e) = get(entries, "then") else { return Vec::new() };
    let items = match &e.value.kind {
        Kind::Seq(items) if items.is_empty() => {
            d.err(e.value.pos, "список then пуст", None);
            return Vec::new();
        }
        Kind::Seq(items) => items,
        Kind::Null => {
            null_error(d, &e.value);
            return Vec::new();
        }
        Kind::Invalid => return Vec::new(),
        Kind::Scalar { .. } | Kind::Map(_) => {
            d.err(e.value.pos, LIST_MSG, Some("каждое соединение — блок с ключом connect и ключами запроса".into()));
            return Vec::new();
        }
    };
    items.iter().filter_map(|item| decode_link(d, item, kind)).collect()
}

fn decode_link(d: &mut Diags, item: &Node, kind: &CheckKind) -> Option<CheckLink> {
    let entries = block(d, item)?;
    for e in entries {
        check_key(d, e, kind);
    }
    // An item without `connect` is a connection with the default parameters.
    let connect = match get(entries, "connect") {
        Some(e) => decode_connect(d, &e.value),
        None => Some(LinkConnect::default()),
    };
    let probe = decode_probe(d, entries, kind);
    Some(CheckLink { connect: connect?, probe })
}

/// Errors for a key of an item that is not a connection's key: the check's own keys, keys of
/// another kind, and unknown keys.
fn check_key(d: &mut Diags, e: &Entry, kind: &CheckKind) {
    let key = e.key.as_str();
    match key {
        "connect" => {}
        "then" => d.err(e.key_pos, "then внутри then не бывает", Some("соединения перечисляются в одном списке then".into())),
        k if WHOLE_KEYS.contains(&k) => {
            d.err(e.key_pos, format!("{k} задаётся для всей проверки, а не для соединения"), Some("в соединении: connect и ключи запроса".into()));
        }
        k if CONNECT_ONLY.contains(&k) => {
            d.err(e.key_pos, format!("{k} пишется внутри connect"), Some(format!("например connect: {{{k}: …}}")));
        }
        k if UNSUPPORTED.contains(&k) => {
            d.err(e.key_pos, format!("{k} пока не поддерживается"), Some("в HAProxy это параметр tcp-check connect; здесь его нет".into()));
        }
        k if !PROBE_KEYS.contains(&k) => {
            d.err(e.key_pos, format!("неизвестный ключ \"{k}\""), Some(format!("в соединении: connect и ключи запроса: {}", PROBE_KEYS.join(", "))));
        }
        "h2" if !matches!(kind, CheckKind::Http | CheckKind::Grpc { .. }) => {
            d.err(e.key_pos, "h2 задаётся только для HTTP-проверки и grpc", None);
        }
        "tcp" if !matches!(kind, CheckKind::Tcp) => d.err(e.key_pos, "tcp задаётся только для вида tcp", None),
        k if HTTP_PROBE_KEYS.contains(&k) && !matches!(kind, CheckKind::Http) => {
            d.err(e.key_pos, format!("{k} задаётся только для вида http"), None);
        }
        _ => {}
    }
}

/// `connect`: a map of the connection's parameters. An empty map is HAProxy's bare `connect`.
fn decode_connect(d: &mut Diags, node: &Node) -> Option<LinkConnect> {
    let entries = fields(d, node, CONNECT_KEYS)?;
    let mut c = LinkConnect::default();
    if let Some(e) = get(entries, "default") {
        c.default = bool_value(d, &e.value).unwrap_or(false);
    }
    if let Some(e) = get(entries, "port") {
        c.port = typed(d, &e.value, value::parse_port);
    }
    c.port_expr = port_expr(d, entries);
    if let Some(e) = get(entries, "addr") {
        c.addr = check_addr(d, &e.value);
    }
    if let Some(e) = get(entries, "ssl") {
        c.tls = bool_value(d, &e.value);
    }
    if let Some(e) = get(entries, "sni") {
        c.sni = text(d, &e.value).map(str::to_string);
    }
    if let Some(e) = get(entries, "alpn") {
        c.alpn = alpn(d, &e.value);
        if c.alpn.is_some() && c.tls == Some(false) {
            d.err(e.key_pos, "alpn задаётся только с ssl", Some("поставьте ssl: true или уберите alpn".into()));
        }
    }
    if let Some(e) = get(entries, "send_proxy") {
        c.send_proxy = bool_value(d, &e.value);
    }
    if let Some(e) = get(entries, "socks4") {
        c.socks4 = bool_value(d, &e.value);
    }
    if let Some(e) = get(entries, "comment") {
        c.comment = text(d, &e.value).map(str::to_string);
    }
    if c.default {
        for e in entries.iter().filter(|e| e.key != "default") {
            d.err(e.key_pos, format!("{} не задаётся вместе с default", e.key), Some("default берёт параметры самой проверки".into()));
        }
    }
    Some(c)
}

/// `alpn`: the protocols offered in the TLS of a connection, with commas between them.
pub(super) fn alpn(d: &mut Diags, node: &Node) -> Option<String> {
    let t = text(d, node)?;
    if t.split(',').all(|name| (1..=255).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_graphic())) {
        return Some(t.to_string());
    }
    d.err(node.pos, format!("alpn \"{t}\": нужны имена протоколов через запятую"), Some("например h2,http/1.1".into()));
    None
}

/// `port_expr`: an expression, which is compiled with the check.
pub(super) fn port_expr(d: &mut Diags, entries: &[Entry]) -> Option<String> {
    let e = get(entries, "port_expr")?;
    if get(entries, "port").is_some() {
        d.err(e.key_pos, "port и port_expr вместе не задаются", None);
        return None;
    }
    text(d, &e.value).map(str::to_string)
}

/// The probe of a connection: what the connection does. Its kind is the check's. Errors leave a
/// field at its default, as the check's own keys do.
fn decode_probe(d: &mut Diags, entries: &[Entry], kind: &CheckKind) -> HealthCheck {
    // No `path` means no request: the connection alone.
    let mut p = HealthCheck { path: None, kind: kind.clone(), ..HealthCheck::default() };
    if let Some(e) = get(entries, "path") {
        p.path = path_plain(d, &e.value);
    }
    if let Some(e) = get(entries, "path_fmt") {
        if get(entries, "path").is_some() {
            d.err(e.key_pos, "path и path_fmt вместе не задаются", None);
        } else {
            p.path_fmt = text(d, &e.value).map(str::to_string);
        }
    }
    if let Some(m) = get(entries, "method").and_then(|e| decode_method(d, &e.value)) {
        p.method = m;
    }
    if let Some(e) = get(entries, "path").filter(|_| p.path.as_deref() == Some("*") && p.method != "OPTIONS") {
        d.err(e.value.pos, "path: \"*\" бывает только с method: OPTIONS", None);
    }
    if let Some(e) = get(entries, "host") {
        p.host = text(d, &e.value).map(str::to_string);
        if p.host.as_deref().is_some_and(|h| has_ctl(h) || (h.contains(' ') && !h.contains("%["))) {
            d.err(e.value.pos, "в host не бывает пробелов и управляющих символов", None);
        }
    }
    if let Some(e) = get(entries, "headers") {
        p.headers = decode_check_headers(d, &e.value).unwrap_or_default();
    }
    if let Some(e) = get(entries, "expect") {
        p.expect = decode_expect(d, &e.value).unwrap_or_default();
    }
    if let Some(e) = get(entries, "disable_on_404") {
        p.disable_on_404 = bool_value(d, &e.value).unwrap_or(false);
    }
    p.body = decode_body(d, entries);
    if let Some(e) = get(entries, "send_state") {
        p.send_state = bool_value(d, &e.value).unwrap_or(false);
    }
    if let Some(e) = get(entries, "version") {
        p.version = super::health::http_version(d, &e.value);
    }
    if let Some(e) = get(entries, "send_comment") {
        p.send_comment = text(d, &e.value).map(str::to_string);
    }
    if let Some(e) = get(entries, "h2") {
        p.h2 = bool_value(d, &e.value).unwrap_or(false);
    }
    if let Some(e) = get(entries, "vars") {
        p.vars = decode_vars(d, &e.value).unwrap_or_default();
    }
    if let Some(e) = get(entries, "tcp") {
        p.tcp_steps = decode_tcp_steps(d, &e.value).unwrap_or_default();
    }
    let has_request = get(entries, "path").is_some() || get(entries, "path_fmt").is_some();
    let request_key = HTTP_PROBE_KEYS.iter().filter(|k| !matches!(**k, "path" | "path_fmt" | "vars")).find_map(|k| get(entries, k));
    if let Some(e) = request_key.filter(|_| matches!(kind, CheckKind::Http) && !has_request) {
        d.err(e.key_pos, format!("{} нужен запрос: задайте path или path_fmt", e.key), None);
    }
    p
}
