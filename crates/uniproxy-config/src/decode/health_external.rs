//! Проверка программой: `health.external` и разрешение на неё, `run.external_checks`.

use crate::error::Diags;
use crate::model::*;
use crate::syntax::{Entry, Kind, Node};
use crate::value;

use super::util::{fields, get, text, typed};

/// Чего у проверки программой нет: соединяется, если надо, сама программа.
const OF_CONNECTIONS: &[&str] = &["then", "tcp", "udp", "dns", "tls", "sni", "send_proxy", "socks4", "h2", "port", "port_expr", "addr", "alpn"];
const PROGRAM_KEYS: &[&str] = &["command", "path"];
const HINT: &str = "пример: health: {external: /usr/local/bin/check-db}";

/// `external` задаёт и вид проверки. Вид без своего ключа — ошибка.
pub(super) fn decode_external(d: &mut Diags, entries: &[Entry], hc: &mut HealthCheck) {
    let of_the_kind = matches!(hc.kind, CheckKind::External { .. });
    let Some(e) = get(entries, "external") else {
        if let Some(t) = get(entries, "type").filter(|_| of_the_kind) {
            d.err(t.value.pos, "вид \"external\" требует программу", Some(HINT.into()));
        }
        return;
    };
    if get(entries, "type").is_some() && !of_the_kind {
        return d.err(e.key_pos, "external задаётся только для вида external", None);
    }
    let foreign = |e: &&Entry| OF_CONNECTIONS.contains(&e.key.as_str()) || super::health::HTTP_KEYS.contains(&e.key.as_str());
    if let Some(e) = entries.iter().find(foreign) {
        d.err(e.key_pos, format!("у проверки программой нет {}: с сервером говорит она сама", e.key), None);
    }
    hc.kind = decode_program(d, &e.value).unwrap_or_default();
    hc.path = None;
}

fn decode_program(d: &mut Diags, node: &Node) -> Option<CheckKind> {
    let (command, path) = match &node.kind {
        Kind::Map(_) => {
            let entries = fields(d, node, PROGRAM_KEYS)?;
            let Some(command) = get(entries, "command") else {
                d.err(node.pos, "external: нет command", Some(HINT.into()));
                return None;
            };
            (&command.value, get(entries, "path").map(|e| &e.value))
        }
        _ => (node, None),
    };
    let path = match path {
        Some(node) => {
            let path = text(d, node)?;
            if path.is_empty() || path.contains(char::is_control) || !path.split(':').all(|dir| dir.starts_with('/')) {
                d.err(node.pos, "path: каталоги через \":\", каждый от корня", Some("например /usr/local/bin:/usr/bin:/bin".into()));
                return None;
            }
            path
        }
        None => EXTERNAL_PATH,
    };
    let name = text(d, command)?;
    if name.is_empty() || name.contains(char::is_control) || name.ends_with('/') || (name.contains('/') && !name.starts_with('/')) {
        d.err(command.pos, format!("command: \"{name}\" — не путь от корня и не имя программы"), Some("аргументов и оболочки нет: программа запускается напрямую".into()));
        return None;
    }
    Some(CheckKind::External { command: name.into(), path: path.into() })
}

/// `external_checks: true` или блок.
pub(super) fn decode_allowed(d: &mut Diags, node: &Node) -> Result<Option<ExternalChecks>, ()> {
    if !matches!(node.kind, Kind::Map(_)) {
        return super::util::bool_value(d, node).map(|on| on.then(ExternalChecks::default)).ok_or(());
    }
    let entries = fields(d, node, &["preserve_env", "setuid", "at_once"]).ok_or(())?;
    let mut allowed = ExternalChecks::default();
    for (key, slot) in [("preserve_env", &mut allowed.preserve_env), ("setuid", &mut allowed.setuid)] {
        if let Some(e) = get(entries, key) {
            *slot = super::util::bool_value(d, &e.value).ok_or(())?;
        }
    }
    if let Some(e) = get(entries, "at_once") {
        allowed.at_once = typed(d, &e.value, |s| value::parse_count_in(s, "at_once", 1, 1000)).ok_or(())?;
    }
    Ok(Some(allowed))
}

/// Программы запускаются, только если это разрешено словами: каждая проверка, которая хочет иначе, — ошибка.
pub(super) fn check_allowed(d: &mut Diags, root: &[Entry]) {
    for e in root {
        match e.key.as_str() {
            "checks" => each(&e.value, &mut |check| refuse(d, check)),
            "sites" | "tcp" | "udp" => walk(d, &e.value),
            _ => {}
        }
    }
}

fn each(node: &Node, f: &mut dyn FnMut(&Node)) {
    match &node.kind {
        Kind::Map(entries) => entries.iter().for_each(|e| f(&e.value)),
        Kind::Seq(items) => items.iter().for_each(f),
        _ => {}
    }
}

fn walk(d: &mut Diags, node: &Node) {
    if let Kind::Map(entries) = &node.kind
        && let Some(e) = get(entries, "health")
    {
        refuse(d, &e.value);
    }
    each(node, &mut |inner| walk(d, inner));
}

fn refuse(d: &mut Diags, check: &Node) {
    if let Kind::Map(entries) = &check.kind
        && let Some(e) = get(entries, "external")
    {
        d.err(e.key_pos, "проверка программой не разрешена", Some("разрешить: run: {external_checks: true}".into()));
    }
}
