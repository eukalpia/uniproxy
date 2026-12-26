//! Top-level `spoe` block and `spoe: [engine]` attachments on sites, routes, and TCP listeners.

use std::collections::HashSet;

use crate::error::{Diags, Pos, first_at};
use crate::model::*;
use crate::syntax::{Entry, Kind, Node};
use crate::value;

use super::health::count_at_least_one;
use super::log::{decode_log_tag, decode_log_targets};
use super::loggers::decode_logger_names;
use super::rules::decode_acls;
use super::util::{
    LIST_MSG, block, bool_value, fields, get, null_error, plain_typed, string_list, text, typed,
    valid_ident,
};

const ENGINE_KEYS: &[&str] = &[
    "to",
    "timeouts",
    "max_frame_size",
    "max_waiting_frames",
    "pipelining",
    "continue_on_error",
    "force_set_var",
    "set_on_error",
    "set_process_time",
    "set_total_time",
    "register_var_names",
    "var_prefix",
    "messages",
    "groups",
    "health",
    "log",
];

const TIMEOUT_KEYS: &[&str] = &["hello", "idle", "processing"];
const MESSAGE_KEYS: &[&str] = &["event", "if", "unless", "args", "acls"];
const HEALTH_KEYS: &[&str] = &["every", "timeout", "rise", "fall"];
const LOG_KEYS: &[&str] = &["global", "targets", "to", "tag", "dontlog_normal"];

/// HAProxy `flt_spoe.c`: `char varname[64]` holds `<scope>.<prefix>.<name>\0`, so 63 bytes max.
const MAX_FULL_VAR_LEN: usize = 63;
/// SPOP `NB-ARGS` is one byte.
const MAX_MSG_ARGS: usize = 255;

/// Decodes the top-level `spoe` map.
pub(super) fn decode_spoe(d: &mut Diags, node: &Node) -> Option<Vec<SpoeEngine>> {
    let entries = block(d, node)?;
    if entries.is_empty() {
        d.err(node.pos, "блок spoe пуст", None);
        return None;
    }
    let mut engines = Vec::with_capacity(entries.len());
    for entry in entries {
        if let Some(engine) = decode_engine(d, entry) {
            engines.push(engine);
        }
    }
    Some(engines)
}

fn decode_engine(d: &mut Diags, entry: &Entry) -> Option<SpoeEngine> {
    let name = &entry.key;
    if !valid_ident(name) {
        d.err(
            entry.key_pos,
            format!("неверное имя SPOE-движка \"{name}\""),
            Some("допустимы буквы, цифры, _ - . (до 64 знаков)".into()),
        );
        return None;
    }
    let f = fields(d, &entry.value, ENGINE_KEYS)?;
    let to = match get(f, "to") {
        Some(e) => decode_to(d, &e.value),
        None => {
            d.err(entry.value.pos, format!("spoe.{name}: обязательный ключ \"to\" отсутствует"), None);
            None
        }
    };
    let timeouts = match get(f, "timeouts") {
        Some(e) => decode_timeouts(d, &e.value),
        None => Some(SpoeTimeouts::default()),
    };
    let max_frame_size = match get(f, "max_frame_size") {
        Some(e) => plain_typed(d, &e.value, "ожидалось целое число", |s| {
            value::parse_count_in(s, "max_frame_size", SpoeEngine::MIN_FRAME_SIZE, SpoeEngine::MAX_FRAME_SIZE)
        }),
        None => Some(SpoeEngine::DEFAULT_MAX_FRAME_SIZE),
    };
    let max_waiting_frames = match get(f, "max_waiting_frames") {
        Some(e) => plain_typed(d, &e.value, "ожидалось целое число", |s| {
            value::parse_count_in(s, "max_waiting_frames", 1, SpoeEngine::MAX_WAITING_FRAMES)
        }),
        None => Some(SpoeEngine::DEFAULT_MAX_WAITING_FRAMES),
    };
    let pipelining = match get(f, "pipelining") {
        Some(e) => bool_value(d, &e.value),
        None => Some(true),
    };
    let continue_on_error = match get(f, "continue_on_error") {
        Some(e) => bool_value(d, &e.value),
        None => Some(false),
    };
    let force_set_var = match get(f, "force_set_var") {
        Some(e) => bool_value(d, &e.value),
        None => Some(false),
    };
    let var_prefix = match get(f, "var_prefix") {
        Some(e) => decode_var_part(d, &e.value, "var_prefix"),
        None => {
            if is_spoe_var_part(name) {
                Some(name.clone())
            } else {
                d.err(
                    entry.key_pos,
                    format!("spoe.{name}: имя движка не годится для var_prefix (допустимы только буквы, цифры, _ и .)"),
                    Some("задайте var_prefix явно, например var_prefix: iprep".into()),
                );
                None
            }
        }
    };
    let pfx_len = var_prefix.as_deref().map_or(0, str::len);
    let set_on_error = decode_txn_var_opt(d, f, "set_on_error", pfx_len);
    let set_process_time = decode_txn_var_opt(d, f, "set_process_time", pfx_len);
    let set_total_time = decode_txn_var_opt(d, f, "set_total_time", pfx_len);
    let register_var_names = match get(f, "register_var_names") {
        Some(e) => decode_register_vars(d, &e.value, pfx_len),
        None => Some(Vec::new()),
    };
    let messages = match get(f, "messages") {
        Some(e) => decode_messages(d, &e.value),
        None => Some(Vec::new()),
    };
    let groups = match get(f, "groups") {
        Some(e) => decode_groups(d, &e.value, messages.as_deref().unwrap_or(&[])),
        None => Some(Vec::new()),
    };
    let health = match get(f, "health") {
        Some(e) => decode_spoe_health(d, &e.value),
        None => Some(None),
    };
    let log = match get(f, "log") {
        Some(e) => decode_spoe_log(d, &e.value),
        None => Some(SpoeLog::default()),
    };

    let (messages, groups) = (messages?, groups?);
    if messages.is_empty() && groups.is_empty() {
        d.err(
            entry.value.pos,
            format!("spoe.{name}: не задано ни одного сообщения в messages"),
            Some("добавьте хотя бы одно сообщение с event или включённое в group".into()),
        );
        return None;
    }
    // Every declared message must either have an event or belong to a group.
    for msg in &messages {
        let in_group = groups.iter().any(|g| g.messages.iter().any(|m| m == &msg.name));
        if msg.event.is_none() && !in_group {
            d.err(
                Pos { line: msg.line, col: msg.col },
                format!("spoe.{name}.messages.{}: у сообщения нет event и оно не входит ни в одну группу", msg.name),
                Some("укажите event или добавьте имя сообщения в groups".into()),
            );
            return None;
        }
    }

    Some(SpoeEngine {
        name: name.clone(),
        to: to?,
        timeouts: timeouts?,
        max_frame_size: max_frame_size?,
        max_waiting_frames: max_waiting_frames?,
        pipelining: pipelining?,
        continue_on_error: continue_on_error?,
        force_set_var: force_set_var?,
        set_on_error: set_on_error?,
        set_process_time: set_process_time?,
        set_total_time: set_total_time?,
        register_var_names: register_var_names?,
        var_prefix: var_prefix?,
        messages,
        groups,
        health: health?,
        log: log?,
        file: d.file().to_string(),
        line: entry.key_pos.line,
    })
}

fn decode_to(d: &mut Diags, node: &Node) -> Option<Vec<Address>> {
    let items: Vec<&Node> = match &node.kind {
        Kind::Seq(items) => items.iter().collect(),
        Kind::Scalar { .. } => vec![node],
        Kind::Null => {
            null_error(d, node);
            return None;
        }
        Kind::Invalid => return None,
        Kind::Map(_) => {
            d.err(node.pos, "ожидался адрес или список адресов", None);
            return None;
        }
    };
    if items.is_empty() {
        d.err(node.pos, "список to пуст", None);
        return None;
    }
    let mut out = Vec::with_capacity(items.len());
    let mut ok = true;
    for item in items {
        let Some(addr) = typed(d, item, value::parse_address) else {
            ok = false;
            continue;
        };
        if matches!(addr, Address::Any { .. }) {
            d.err(
                item.pos,
                format!("адрес агента должен указывать хост, IP или unix-сокет, а не \"{addr}\""),
                Some("например 127.0.0.1:12345 или unix:/run/spoa.sock".into()),
            );
            ok = false;
            continue;
        }
        if out.contains(&addr) {
            d.err(item.pos, format!("адрес \"{addr}\" уже указан в to"), None);
            ok = false;
            continue;
        }
        out.push(addr);
    }
    ok.then_some(out)
}

fn decode_timeouts(d: &mut Diags, node: &Node) -> Option<SpoeTimeouts> {
    let f = fields(d, node, TIMEOUT_KEYS)?;
    let mut t = SpoeTimeouts::default();
    let mut ok = true;
    for (key, slot) in [("hello", &mut t.hello), ("idle", &mut t.idle), ("processing", &mut t.processing)] {
        if let Some(e) = get(f, key) {
            match typed(d, &e.value, value::parse_duration) {
                Some(dur) => *slot = dur,
                None => ok = false,
            }
        }
    }
    ok.then_some(t)
}

fn is_spoe_var_part(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
}

fn decode_var_part(d: &mut Diags, node: &Node, key: &str) -> Option<String> {
    let s = text(d, node)?;
    if !is_spoe_var_part(s) {
        d.err(
            node.pos,
            format!("{key}: недопустимое имя \"{s}\""),
            Some("допустимы только буквы, цифры, _ и .".into()),
        );
        return None;
    }
    // Leave room for `<scope>.` (max 5 bytes) and `.x` (2 bytes).
    if key == "var_prefix" && s.len() + 7 > MAX_FULL_VAR_LEN {
        d.err(node.pos, format!("{key} слишком длинный (не больше {} байт)", MAX_FULL_VAR_LEN - 7), None);
        return None;
    }
    Some(s.to_string())
}

fn decode_txn_var_opt(d: &mut Diags, entries: &[Entry], key: &str, pfx_len: usize) -> Option<Option<String>> {
    let Some(e) = get(entries, key) else {
        return Some(None);
    };
    let name = decode_var_part(d, &e.value, key)?;
    // `txn.<prefix>.<name>` must fit within HAProxy's 63-byte variable name limit.
    if pfx_len > 0 && 4 + pfx_len + 1 + name.len() > MAX_FULL_VAR_LEN {
        d.err(
            e.value.pos,
            format!("{key}: полное имя txn.<var_prefix>.{name} длиннее {MAX_FULL_VAR_LEN} байт"),
            None,
        );
        return None;
    }
    Some(Some(name))
}

fn decode_register_vars(d: &mut Diags, node: &Node, pfx_len: usize) -> Option<Vec<String>> {
    let items = string_list(d, node, "register_var_names")?;
    let mut out = Vec::with_capacity(items.len());
    let mut seen = HashSet::new();
    let mut ok = true;
    for (name, pos) in items {
        if !is_spoe_var_part(&name) {
            d.err(
                pos,
                format!("register_var_names: недопустимое имя переменной \"{name}\""),
                Some("допустимы только буквы, цифры, _ и .".into()),
            );
            ok = false;
            continue;
        }
        // Longest scope is `proc.` / `sess.` (5 bytes) + prefix + `.` + name.
        if pfx_len > 0 && 5 + pfx_len + 1 + name.len() > MAX_FULL_VAR_LEN {
            d.err(pos, format!("register_var_names: полное имя с префиксом длиннее {MAX_FULL_VAR_LEN} байт: \"{name}\""), None);
            ok = false;
            continue;
        }
        if !seen.insert(name.clone()) {
            d.err(pos, format!("register_var_names: переменная \"{name}\" указана дважды"), None);
            ok = false;
            continue;
        }
        out.push(name);
    }
    ok.then_some(out)
}

fn decode_messages(d: &mut Diags, node: &Node) -> Option<Vec<SpoeMessage>> {
    let entries = block(d, node)?;
    if entries.is_empty() {
        d.err(node.pos, "блок messages пуст", None);
        return None;
    }
    let mut out = Vec::with_capacity(entries.len());
    let mut ok = true;
    for entry in entries {
        match decode_message(d, entry) {
            Some(msg) => out.push(msg),
            None => ok = false,
        }
    }
    ok.then_some(out)
}

fn decode_message(d: &mut Diags, entry: &Entry) -> Option<SpoeMessage> {
    let name = &entry.key;
    if !valid_ident(name) {
        d.err(
            entry.key_pos,
            format!("неверное имя SPOE-сообщения \"{name}\""),
            Some("допустимы буквы, цифры, _ - . (до 64 знаков)".into()),
        );
        return None;
    }
    let f = fields(d, &entry.value, MESSAGE_KEYS)?;
    let event = match get(f, "event") {
        Some(e) => {
            let raw = text(d, &e.value)?;
            match SpoeEvent::parse(raw) {
                Some(ev) => Some(ev),
                None => {
                    let allowed: Vec<&str> = SpoeEvent::ALL.iter().map(|ev| ev.as_str()).collect();
                    d.err(
                        e.value.pos,
                        format!("неизвестное событие SPOE \"{raw}\""),
                        Some(format!("допустимы: {}", allowed.join(", "))),
                    );
                    return None;
                }
            }
        }
        None => None,
    };
    let cond = decode_msg_cond(d, f)?;
    let acls = match get(f, "acls") {
        Some(e) => decode_acls(d, &e.value)?,
        None => Vec::new(),
    };
    let args = match get(f, "args") {
        Some(e) => decode_args(d, &e.value)?,
        None => Vec::new(),
    };
    Some(SpoeMessage {
        name: name.clone(),
        event,
        cond,
        acls,
        args,
        line: entry.key_pos.line,
        col: entry.key_pos.col,
    })
}

fn decode_msg_cond(d: &mut Diags, entries: &[Entry]) -> Option<Option<RuleText>> {
    match (get(entries, "if"), get(entries, "unless")) {
        (Some(a), Some(_)) => {
            d.err(a.key_pos, "if и unless нельзя задавать вместе", None);
            None
        }
        (Some(e), None) | (None, Some(e)) => {
            let body = text(d, &e.value)?.trim();
            if body.is_empty() {
                d.err(e.value.pos, format!("условие {} пусто", e.key), None);
                return None;
            }
            Some(Some(RuleText {
                text: format!("{} {body}", e.key),
                file: d.file().to_string(),
                line: e.value.pos.line,
                col: e.value.pos.col,
            }))
        }
        (None, None) => Some(None),
    }
}

fn decode_args(d: &mut Diags, node: &Node) -> Option<Vec<SpoeArg>> {
    let items = string_list(d, node, "args")?;
    if items.len() > MAX_MSG_ARGS {
        d.err(node.pos, format!("args: не больше {MAX_MSG_ARGS} аргументов в одном сообщении"), None);
        return None;
    }
    let mut out = Vec::with_capacity(items.len());
    let mut ok = true;
    for (raw, pos) in items {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            d.err(pos, "пустой аргумент в args", None);
            ok = false;
            continue;
        }
        let (name, expr) = split_arg(trimmed);
        if name.is_some_and(|n| n.is_empty()) {
            d.err(pos, format!("пустое имя аргумента в \"{trimmed}\""), Some("укажите имя перед '=' или уберите '='".into()));
            ok = false;
            continue;
        }
        if expr.is_empty() {
            d.err(pos, format!("отсутствует выражение после '=' в \"{trimmed}\""), None);
            ok = false;
            continue;
        }
        out.push(SpoeArg {
            name: name.unwrap_or("").to_string(),
            expr: RuleText {
                text: expr.to_string(),
                file: d.file().to_string(),
                line: pos.line,
                col: pos.col,
            },
        });
    }
    ok.then_some(out)
}

/// Splits `name=expr` when `=` appears before any `(` and the name has no whitespace.
/// Positional expressions like `hdr(host)` or `str(a=b)` stay intact with `None` name.
fn split_arg(s: &str) -> (Option<&str>, &str) {
    let Some(eq) = s.find('=') else {
        return (None, s);
    };
    let left = &s[..eq];
    if left.contains('(') || left.bytes().any(|b| b.is_ascii_whitespace()) {
        return (None, s);
    }
    (Some(left), s[eq + 1..].trim())
}

fn decode_groups(d: &mut Diags, node: &Node, messages: &[SpoeMessage]) -> Option<Vec<SpoeGroup>> {
    let entries = block(d, node)?;
    if entries.is_empty() {
        d.err(node.pos, "блок groups пуст", None);
        return None;
    }
    let mut out = Vec::with_capacity(entries.len());
    let mut ok = true;
    for entry in entries {
        if !valid_ident(&entry.key) {
            d.err(
                entry.key_pos,
                format!("неверное имя SPOE-группы \"{}\"", entry.key),
                Some("допустимы буквы, цифры, _ - . (до 64 знаков)".into()),
            );
            ok = false;
            continue;
        }
        let Some(items) = string_list(d, &entry.value, &format!("groups.{}", entry.key)) else {
            ok = false;
            continue;
        };
        let mut msg_names = Vec::with_capacity(items.len());
        let mut seen = HashSet::new();
        for (msg_name, pos) in items {
            if !messages.iter().any(|m| m.name == msg_name) {
                d.err(
                    pos,
                    format!("группа \"{}\": неизвестное сообщение \"{msg_name}\"", entry.key),
                    Some("объявите его в блоке messages этого движка".into()),
                );
                ok = false;
                continue;
            }
            if !seen.insert(msg_name.clone()) {
                d.err(pos, format!("группа \"{}\": сообщение \"{msg_name}\" указано дважды", entry.key), None);
                ok = false;
                continue;
            }
            msg_names.push(msg_name);
        }
        out.push(SpoeGroup {
            name: entry.key.clone(),
            messages: msg_names,
            line: entry.key_pos.line,
            col: entry.key_pos.col,
        });
    }
    ok.then_some(out)
}

fn decode_spoe_health(d: &mut Diags, node: &Node) -> Option<Option<SpoeHealth>> {
    match &node.kind {
        Kind::Scalar { text: t, .. } if t == "off" => Some(None),
        Kind::Scalar { .. } => bool_value(d, node).map(|on| on.then(SpoeHealth::default)),
        Kind::Map(_) => {
            let f = fields(d, node, HEALTH_KEYS)?;
            let mut h = SpoeHealth::default();
            let mut ok = true;
            if let Some(e) = get(f, "every") {
                match typed(d, &e.value, value::parse_duration) {
                    Some(v) => h.every = v,
                    None => ok = false,
                }
            }
            if let Some(e) = get(f, "timeout") {
                match typed(d, &e.value, value::parse_duration) {
                    Some(v) => h.timeout = v,
                    None => ok = false,
                }
            }
            if let Some(e) = get(f, "rise") {
                match count_at_least_one(d, &e.value, "rise") {
                    Some(v) => h.rise = v,
                    None => ok = false,
                }
            }
            if let Some(e) = get(f, "fall") {
                match count_at_least_one(d, &e.value, "fall") {
                    Some(v) => h.fall = v,
                    None => ok = false,
                }
            }
            ok.then_some(Some(h))
        }
        Kind::Null => {
            null_error(d, node);
            None
        }
        Kind::Seq(_) => {
            d.err(node.pos, "health: ожидалось true, false, off или блок", None);
            None
        }
        Kind::Invalid => None,
    }
}

fn decode_spoe_log(d: &mut Diags, node: &Node) -> Option<SpoeLog> {
    if let Kind::Scalar { text: t, quoted } = &node.kind {
        return match (t.as_str(), *quoted) {
            ("off", _) | ("false", false) => Some(SpoeLog::default()),
            ("global", _) | ("true", false) => Some(SpoeLog { enabled: true, global: true, ..SpoeLog::default() }),
            _ => {
                d.err(
                    node.pos,
                    format!("log: недопустимое значение \"{t}\""),
                    Some("допустимы off, global, true, false или блок с global, targets, to, tag, dontlog_normal".into()),
                );
                None
            }
        };
    }
    let f = fields(d, node, LOG_KEYS)?;
    let global = match get(f, "global") {
        Some(e) => bool_value(d, &e.value),
        None => Some(false),
    };
    let dontlog_normal = match get(f, "dontlog_normal") {
        Some(e) => bool_value(d, &e.value),
        None => Some(false),
    };
    let targets = match get(f, "targets") {
        Some(e) => decode_log_targets(d, &e.value),
        None => Some(Vec::new()),
    };
    let to = match get(f, "to") {
        Some(e) => decode_logger_names(d, &e.value),
        None => Some(Vec::new()),
    };
    let tag = match get(f, "tag") {
        Some(e) => decode_log_tag(d, &e.value).map(Some),
        None => Some(None),
    };
    Some(SpoeLog {
        enabled: true,
        global: global?,
        dontlog_normal: dontlog_normal?,
        targets: targets?,
        to: to?,
        tag: tag?,
    })
}

/// Decodes `spoe: engine` or `spoe: [engine1, engine2]` on a site, route, or TCP listener.
pub(super) fn decode_spoe_refs(d: &mut Diags, node: &Node) -> Option<Vec<RuleText>> {
    let items: Vec<(String, Pos)> = match &node.kind {
        Kind::Scalar { .. } => vec![(text(d, node)?.to_owned(), node.pos)],
        Kind::Seq(_) => string_list(d, node, "spoe")?,
        Kind::Null => {
            null_error(d, node);
            return None;
        }
        Kind::Map(_) => {
            d.err(node.pos, LIST_MSG, None);
            return None;
        }
        Kind::Invalid => return None,
    };
    let mut out = Vec::with_capacity(items.len());
    let mut seen: Vec<(String, Pos)> = Vec::new();
    let mut ok = true;
    for (name, pos) in items {
        if !valid_ident(&name) {
            d.err(pos, format!("spoe: неверное имя движка \"{name}\""), None);
            ok = false;
            continue;
        }
        if let Some((_, first)) = seen.iter().find(|(n, _)| *n == name) {
            d.err(pos, format!("spoe: движок \"{name}\" уже подключён здесь"), Some(first_at(*first)));
            ok = false;
            continue;
        }
        seen.push((name.clone(), pos));
        out.push(RuleText {
            text: name,
            file: d.file().to_string(),
            line: pos.line,
            col: pos.col,
        });
    }
    ok.then_some(out)
}

/// Validates all `spoe` references across sites, routes, and TCP listeners:
/// - every named engine must exist in top-level `spoe`;
/// - every event declared by an attached engine must have a valid place at its attachment;
/// - a route must not re-attach an engine already attached to its site;
/// - an engine's `to` address must not point back to one of this proxy's own active listeners.
pub(super) fn check_refs(
    d: &mut Diags,
    engines: &[SpoeEngine],
    sites: &[Site],
    tcp: &[(TcpListener, Pos)],
    active_listeners: &[&Address],
) {
    for engine in engines {
        for addr in &engine.to {
            if addr.port() == Some(0) {
                continue;
            }
            if active_listeners.iter().any(|l| l.port() != Some(0) && l.overlaps(addr)) {
                d.err(
                    Pos { line: engine.line, col: 1 },
                    format!("spoe.{}: адрес агента \"{addr}\" совпадает со слушателем самого прокси (цикл)", engine.name),
                    None,
                );
            }
        }
    }

    for site in sites {
        let site_has_servers = site.routes.iter().any(|r| r.action.proxy().is_some_and(|p| !p.backends.is_empty()));
        for r in &site.spoe {
            let pos = Pos { line: r.line, col: r.col };
            let Some(engine) = engines.iter().find(|e| e.name == r.text) else {
                d.err(pos, format!("сайт \"{}\": неизвестный SPOE-движок \"{}\"", site.host, r.text), Some("объявите его в блоке spoe верхнего уровня".into()));
                continue;
            };
            check_site_events(d, &site.host, engine, pos, site_has_servers);
        }
        for route in &site.routes {
            let route_has_servers = route.action.proxy().is_some_and(|p| !p.backends.is_empty());
            for r in &route.spoe {
                let pos = Pos { line: r.line, col: r.col };
                if let Some(first) = site.spoe.iter().find(|s| s.text == r.text) {
                    d.err(
                        pos,
                        format!("маршрут сайта \"{}\": SPOE-движок \"{}\" уже подключён к самому сайту", site.host, r.text),
                        Some(first_at(Pos { line: first.line, col: first.col })),
                    );
                    continue;
                }
                let Some(engine) = engines.iter().find(|e| e.name == r.text) else {
                    d.err(pos, format!("маршрут сайта \"{}\": неизвестный SPOE-движок \"{}\"", site.host, r.text), Some("объявите его в блоке spoe верхнего уровня".into()));
                    continue;
                };
                check_route_events(d, &site.host, engine, pos, route_has_servers);
            }
        }
    }

    for (listener, _) in tcp {
        for r in &listener.spoe {
            let pos = Pos { line: r.line, col: r.col };
            let Some(engine) = engines.iter().find(|e| e.name == r.text) else {
                d.err(pos, format!("tcp {}: неизвестный SPOE-движок \"{}\"", listener.listen, r.text), Some("объявите его в блоке spoe верхнего уровня".into()));
                continue;
            };
            check_tcp_events(d, &listener.listen, engine, pos);
        }
    }
}

fn check_site_events(d: &mut Diags, host: &str, engine: &SpoeEngine, pos: Pos, has_servers: bool) {
    for msg in &engine.messages {
        let Some(ev) = msg.event else { continue };
        match ev {
            SpoeEvent::OnClientSession
            | SpoeEvent::OnSwitchingRules
            | SpoeEvent::OnFrontendHttpRequest
            | SpoeEvent::OnBackendHttpRequest
            | SpoeEvent::OnHttpResponse => {}
            SpoeEvent::OnServerSession if has_servers => {}
            SpoeEvent::OnServerSession => {
                d.err(
                    pos,
                    format!(
                        "сайт \"{host}\": spoe.{} использует событие \"on-server-session\" (сообщение \"{}\"), но у сайта нет бэкенд-серверов",
                        engine.name, msg.name
                    ),
                    None,
                );
            }
            SpoeEvent::OnFrontendTcpRequest | SpoeEvent::OnBackendTcpRequest | SpoeEvent::OnTcpResponse => {
                d.err(
                    pos,
                    format!(
                        "сайт \"{host}\": spoe.{} использует TCP-событие \"{}\" (сообщение \"{}\"), которому нет места в HTTP-сайте",
                        engine.name,
                        ev.as_str(),
                        msg.name
                    ),
                    Some("используйте HTTP-события или подключите движок к tcp-слушателю".into()),
                );
            }
        }
    }
}

fn check_route_events(d: &mut Diags, host: &str, engine: &SpoeEngine, pos: Pos, has_servers: bool) {
    for msg in &engine.messages {
        let Some(ev) = msg.event else { continue };
        match ev {
            SpoeEvent::OnBackendHttpRequest | SpoeEvent::OnHttpResponse => {}
            SpoeEvent::OnServerSession if has_servers => {}
            SpoeEvent::OnServerSession => {
                d.err(
                    pos,
                    format!(
                        "маршрут сайта \"{host}\": spoe.{} использует событие \"on-server-session\" (сообщение \"{}\"), но у маршрута нет серверов",
                        engine.name, msg.name
                    ),
                    None,
                );
            }
            _ => {
                d.err(
                    pos,
                    format!(
                        "маршрут сайта \"{host}\": spoe.{} использует событие \"{}\" (сообщение \"{}\"), которому нет места в маршруте",
                        engine.name,
                        ev.as_str(),
                        msg.name
                    ),
                    Some("в маршруте допустимы on-backend-http-request, on-server-session и on-http-response; остальные задаются на сайте или в tcp".into()),
                );
            }
        }
    }
}

fn check_tcp_events(d: &mut Diags, listen: &Address, engine: &SpoeEngine, pos: Pos) {
    for msg in &engine.messages {
        let Some(ev) = msg.event else { continue };
        match ev {
            SpoeEvent::OnClientSession
            | SpoeEvent::OnServerSession
            | SpoeEvent::OnFrontendTcpRequest
            | SpoeEvent::OnSwitchingRules
            | SpoeEvent::OnBackendTcpRequest
            | SpoeEvent::OnTcpResponse => {}
            SpoeEvent::OnFrontendHttpRequest | SpoeEvent::OnBackendHttpRequest | SpoeEvent::OnHttpResponse => {
                d.err(
                    pos,
                    format!(
                        "tcp {listen}: spoe.{} использует HTTP-событие \"{}\" (сообщение \"{}\"), которому нет места в TCP-слушателе",
                        engine.name,
                        ev.as_str(),
                        msg.name
                    ),
                    Some("подключите движок к сайту или маршруту".into()),
                );
            }
        }
    }
}
