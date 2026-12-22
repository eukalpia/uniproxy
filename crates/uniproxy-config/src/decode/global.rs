//! Глобальные блоки `api`, `run` и `limits`.

use std::path::PathBuf;

use crate::error::Diags;
use crate::model::*;
use crate::syntax::{Kind, Node};
use crate::value;

use super::util::{LIST_MSG, fields, get, text, typed};

const API_KEYS: &[&str] = &["token"];
const RUN_KEYS: &[&str] = &["user", "group", "chroot", "pidfile", "hard_stop_after", "cpu_map"];

const LIMITS_KEYS: &[&str] = &["max_header", "max_body", "max_connections", "max_compressions", "header_timeout"];

/// `trusted_proxies: [10.0.0.0/8, 192.0.2.7, ...]`.
pub(super) fn decode_trusted_proxies(d: &mut Diags, node: &Node) -> Option<Vec<IpNet>> {
    let Kind::Seq(items) = &node.kind else {
        d.err(node.pos, LIST_MSG, Some("например [10.0.0.0/8, 192.0.2.7]".into()));
        return None;
    };
    let nets: Vec<Option<IpNet>> = items.iter().map(|n| typed(d, n, value::parse_ip_net)).collect();
    nets.into_iter().collect()
}

/// `api: { token: "<секрет>" | "env:ИМЯ" }`.
pub(super) fn decode_api(d: &mut Diags, node: &Node) -> Option<ApiConfig> {
    let entries = fields(d, node, API_KEYS)?;
    let Some(e) = get(entries, "token") else { return Some(ApiConfig::default()) };
    let raw = text(d, &e.value)?;
    let token = match raw.strip_prefix("env:") {
        Some(var) => match std::env::var(var) {
            Ok(v) => v,
            Err(_) => {
                d.err(e.value.pos, format!("переменная окружения {var} не задана"), None);
                return None;
            }
        },
        None => raw.to_string(),
    };
    if token.len() < 24 || token.bytes().any(|b| !b.is_ascii_graphic()) {
        d.err(e.value.pos, "токен API: не короче 24 печатных символов без пробелов", Some("например: openssl rand -hex 24".into()));
        return None;
    }
    Some(ApiConfig { token: Some(token) })
}

/// `run: { user, group, chroot }`.
pub(super) fn decode_run(d: &mut Diags, node: &Node) -> Option<RunAs> {
    let entries = fields(d, node, RUN_KEYS)?;
    let mut r = RunAs::default();
    let mut ok = true;
    for (key, slot) in [("user", &mut r.user), ("group", &mut r.group)] {
        if let Some(e) = get(entries, key) {
            match text(d, &e.value) {
                Some(v) if !v.is_empty() && v.len() <= 64 && v.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')) => {
                    *slot = Some(v.to_string());
                }
                Some(v) => {
                    d.err(e.value.pos, format!("неверное имя: \"{v}\""), None);
                    ok = false;
                }
                None => ok = false,
            }
        }
    }
    if let Some(e) = get(entries, "chroot") {
        match text(d, &e.value) {
            Some(p) if p.starts_with('/') => r.chroot = Some(PathBuf::from(p)),
            Some(p) => {
                d.err(e.value.pos, format!("chroot должен быть абсолютным путём: \"{p}\""), None);
                ok = false;
            }
            None => ok = false,
        }
    }
    if let Some(e) = get(entries, "pidfile") {
        match text(d, &e.value) {
            Some(p) if p.starts_with('/') => r.pidfile = Some(PathBuf::from(p)),
            Some(p) => {
                d.err(e.value.pos, format!("pidfile должен быть абсолютным путём: \"{p}\""), None);
                ok = false;
            }
            None => ok = false,
        }
    }
    if let Some(e) = get(entries, "hard_stop_after") {
        match typed(d, &e.value, value::parse_duration) {
            Some(t) => r.hard_stop_after = t,
            None => ok = false,
        }
    }
    if let Some(e) = get(entries, "cpu_map") {
        match typed(d, &e.value, value::parse_cpu_map) {
            Some(m) => r.cpu_map = m,
            None => ok = false,
        }
    }
    ok.then_some(r)
}

pub(super) fn decode_limits(d: &mut Diags, node: &Node) -> Option<Limits> {
    let entries = fields(d, node, LIMITS_KEYS)?;
    let base = Limits::default();
    let max_header = match get(entries, "max_header") {
        Some(e) => typed(d, &e.value, value::parse_size),
        None => Some(base.max_header),
    };
    let max_body = match get(entries, "max_body") {
        Some(e) => typed(d, &e.value, value::parse_size).map(Some),
        None => Some(base.max_body),
    };
    let max_connections = match get(entries, "max_connections") {
        Some(e) => typed(d, &e.value, value::parse_max_connections),
        None => Some(base.max_connections),
    };
    let max_compressions = match get(entries, "max_compressions") {
        Some(e) => typed(d, &e.value, value::parse_max_connections),
        None => Some(base.max_compressions),
    };
    let header_timeout = match get(entries, "header_timeout") {
        Some(e) => typed(d, &e.value, value::parse_duration),
        None => Some(base.header_timeout),
    };
    Some(Limits {
        max_compressions: max_compressions?,
        max_connections: max_connections?,
        max_header: max_header?,
        max_body: max_body?,
        header_timeout: header_timeout?,
    })
}
