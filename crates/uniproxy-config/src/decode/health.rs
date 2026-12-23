//! Проверки здоровья бэкендов: блок `health`, каналы и тайминги.

use crate::error::Diags;
use crate::model::*;
use crate::syntax::{Entry, Kind, Node};
use crate::value;

use super::check_rules::{decode_agent, decode_expect, decode_tcp_steps};
use super::util::{block, bool_value, fields, get, null_error, parse_count, plain, plain_typed, text, typed};

const HTTP_HEALTH_KEYS: &[&str] = &[
    "path",
    "every",
    "timeout",
    "rise",
    "fall",
    "fastinter",
    "downinter",
    "init_state",
    "log_checks",
    "type",
    "expect",
    "disable_on_404",
    "tcp",
    "agent",
    "method",
    "host",
    "headers",
    "sni",
    "observe",
    "error_limit",
    "on_error",
    "user",
    "mysql",
    "port",
    "addr",
    "tls",
    "send_proxy",
];
const TCP_HEALTH_KEYS: &[&str] = &[
    "every",
    "timeout",
    "rise",
    "fall",
    "fastinter",
    "downinter",
    "init_state",
    "log_checks",
    "type",
    "tcp",
    "agent",
    "sni",
    "observe",
    "error_limit",
    "on_error",
    "user",
    "mysql",
    "port",
    "addr",
    "send_proxy",
];

pub(super) fn default_http_health() -> HealthCheck {
    HealthCheck::default()
}

pub(super) fn default_tcp_health() -> HealthCheck {
    HealthCheck::tcp()
}

/// Проверка здоровья. `off` выключает, блок задаёт поля. `tcp` — без `path`.
pub(super) fn decode_health(d: &mut Diags, node: &Node, tcp: bool) -> Option<HealthCheck> {
    let mut hc = if tcp {
        default_tcp_health()
    } else {
        default_http_health()
    };
    let allowed = if tcp {
        TCP_HEALTH_KEYS
    } else {
        HTTP_HEALTH_KEYS
    };
    match &node.kind {
        Kind::Scalar { text, .. } if text == "off" => {
            hc.enabled = false;
            Some(hc)
        }
        Kind::Scalar { text, .. } => {
            let hint = if tcp {
                "допустимо: off или блок с полями every, timeout, rise, fall"
            } else {
                "допустимо: off или блок с полями path, every, timeout, rise, fall"
            };
            d.err(
                node.pos,
                format!("недопустимое значение \"{text}\""),
                Some(hint.into()),
            );
            None
        }
        Kind::Map(_) => {
            let entries = fields(d, node, allowed)?;
            if let Some(e) = get(entries, "path") {
                let p = path_plain(d, &e.value);
                if let Some(p) = p {
                    hc.path = Some(p);
                }
            }
            if let Some(e) = get(entries, "every") {
                hc.every = typed(d, &e.value, value::parse_duration).unwrap_or(hc.every);
            }
            if let Some(e) = get(entries, "timeout") {
                hc.timeout = typed(d, &e.value, value::parse_duration).unwrap_or(hc.timeout);
            }
            if let Some(e) = get(entries, "rise") {
                hc.rise = count_at_least_one(d, &e.value, "rise").unwrap_or(hc.rise);
            }
            if let Some(e) = get(entries, "fall") {
                hc.fall = count_at_least_one(d, &e.value, "fall").unwrap_or(hc.fall);
            }
            decode_health_extra(d, entries, &mut hc, tcp);
            decode_wire_keys(d, node, entries, &mut hc);
            Some(hc)
        }
        Kind::Seq(_) => {
            d.err(
                node.pos,
                "недопустимое значение",
                Some("допустимо: off или блок".into()),
            );
            None
        }
        Kind::Null => {
            null_error(d, node);
            None
        }
        Kind::Invalid => None,
    }
}

fn path_plain(d: &mut Diags, node: &Node) -> Option<String> {
    let p = text(d, node)?;
    if !p.starts_with('/') {
        d.err(node.pos, "путь должен начинаться с \"/\"", None);
        return None;
    }
    Some(p.to_string())
}

fn count_at_least_one(d: &mut Diags, node: &Node, name: &str) -> Option<u32> {
    let n = plain_typed(d, node, "ожидалось целое число", parse_count)?;
    if n == 0 {
        d.err(node.pos, format!("{name} должен быть не меньше 1"), None);
        return None;
    }
    match u32::try_from(n) {
        Ok(v) => Some(v),
        Err(_) => {
            d.err(node.pos, format!("{name} слишком большой"), None);
            None
        }
    }
}

/// Ключи проверки здоровья сверх every/timeout/rise/fall: тайминги, вид, правила, агент.
/// Ошибки пишутся в `d`; при ошибке поле остаётся по умолчанию (конфиг всё равно не пройдёт).
fn decode_health_extra(d: &mut Diags, entries: &[Entry], hc: &mut HealthCheck, tcp: bool) {
    if let Some(e) = get(entries, "fastinter") {
        hc.fastinter = typed(d, &e.value, value::parse_duration);
    }
    if let Some(e) = get(entries, "downinter") {
        hc.downinter = typed(d, &e.value, value::parse_duration);
    }
    if let Some(e) = get(entries, "init_state") {
        hc.init_state = decode_init_state(d, &e.value).unwrap_or(hc.init_state);
    }
    if let Some(e) = get(entries, "log_checks") {
        hc.log_checks = bool_value(d, &e.value).unwrap_or(false);
    }
    match get(entries, "type") {
        Some(e) => hc.kind = decode_check_kind(d, &e.value, tcp).unwrap_or_else(|| hc.kind.clone()),
        // A `tcp:` sequence without `type` is a TCP check, not the route's HTTP default.
        None if get(entries, "tcp").is_some() => hc.kind = CheckKind::Tcp,
        None => {}
    }
    if let Some(e) = get(entries, "expect") {
        hc.expect = decode_expect(d, &e.value).unwrap_or_default();
    }
    if let Some(e) = get(entries, "disable_on_404") {
        hc.disable_on_404 = bool_value(d, &e.value).unwrap_or(false);
    }
    if let Some(e) = get(entries, "tcp") {
        hc.tcp_steps = decode_tcp_steps(d, &e.value).unwrap_or_default();
    }
    if let Some(e) = get(entries, "agent") {
        hc.agent = decode_agent(d, &e.value);
    }
    if let Some(m) = get(entries, "method").and_then(|e| decode_method(d, &e.value)) {
        hc.method = m;
    }
    if let Some(e) = get(entries, "host") {
        hc.host = text(d, &e.value).map(str::to_string);
    }
    if let Some(e) = get(entries, "headers") {
        hc.headers = decode_check_headers(d, &e.value).unwrap_or_default();
    }
    if let Some(e) = get(entries, "sni") {
        hc.sni = text(d, &e.value).map(str::to_string);
    }
    if let Some(e) = get(entries, "observe") {
        hc.observe = decode_observe(d, &e.value, tcp).ok().flatten();
    }
    if let Some(e) = get(entries, "error_limit") {
        hc.error_limit = count_at_least_one(d, &e.value, "error_limit").unwrap_or(hc.error_limit);
    }
    if let Some(e) = get(entries, "on_error") {
        hc.on_error = decode_on_error(d, &e.value).unwrap_or(hc.on_error);
    }
    if let Some(e) = get(entries, "port") {
        hc.port = typed(d, &e.value, value::parse_port);
    }
    if let Some(e) = get(entries, "addr") {
        hc.addr = check_addr(d, &e.value);
    }
    if let Some(e) = get(entries, "tls") {
        hc.tls = bool_value(d, &e.value);
    }
    if let Some(e) = get(entries, "send_proxy") {
        hc.send_proxy = bool_value(d, &e.value);
    }
}

/// An IP address for a check: `addr: 10.0.0.9` or `addr: "[::1]"`.
fn check_addr(d: &mut Diags, node: &Node) -> Option<std::net::IpAddr> {
    let t = text(d, node)?;
    match t.trim_start_matches('[').trim_end_matches(']').parse() {
        Ok(ip) => Some(ip),
        Err(_) => {
            d.err(node.pos, format!("addr проверки должен быть IP-адресом, а не \"{t}\""), None);
            None
        }
    }
}

/// `check: {port, addr}` of one server. Empty is an error: it would do nothing.
pub(super) fn decode_server_check(d: &mut Diags, node: &Node) -> Option<ServerCheck> {
    let entries = fields(d, node, &["port", "addr"])?;
    if entries.is_empty() {
        d.err(node.pos, "check сервера пуст: задайте port и/или addr", None);
        return None;
    }
    let port = match get(entries, "port") {
        Some(e) => typed(d, &e.value, value::parse_port).map(Some)?,
        None => None,
    };
    let addr = match get(entries, "addr") {
        Some(e) => Some(check_addr(d, &e.value)?),
        None => None,
    };
    Some(ServerCheck { port, addr })
}

/// Checks of a route's servers and its health settings that need each other: a server's `check`
/// needs the route's health to be on, and a route's `port`, `addr`, `tls` need the check to run.
pub(super) fn check_server_checks(d: &mut Diags, backends: &[Backend], health: &HealthCheck, pos: crate::error::Pos) -> bool {
    if health.enabled || backends.iter().all(|b| b.check.is_none()) {
        return true;
    }
    d.err(pos, "check у сервера задан, а health маршрута выключен: проверки не будет", None);
    false
}

/// `user` и `mysql`: данные для входа в проверках mysql и pgsql (tcpcheck.c). Ключи других видов — ошибка.
/// Пустой или слишком длинный `user` не попадает в пакет: проверка отказывает при декодировании.
fn decode_wire_keys(d: &mut Diags, node: &Node, entries: &[Entry], hc: &mut HealthCheck) {
    let user_key = get(entries, "user");
    let mode_key = get(entries, "mysql");
    let user = user_key.and_then(|e| text(d, &e.value)).map(str::to_string);
    let mode = mode_key.and_then(|e| decode_mysql_mode(d, &e.value));
    match hc.kind.clone() {
        CheckKind::Mysql { .. } => {
            if mode_key.is_some() && user_key.is_none() {
                d.err(mode_key.map_or(node.pos, |e| e.key_pos), "mysql задаётся только вместе с user", None);
            }
            let mode = mode.unwrap_or_default();
            let problem = user.as_deref().and_then(|name| user_problem(&CheckKind::Mysql { user: None, mode }, name));
            if let Some(problem) = problem {
                d.err(user_key.map_or(node.pos, |e| e.value.pos), problem, None);
            }
            hc.kind = CheckKind::Mysql { user, mode };
        }
        CheckKind::Pgsql { .. } => {
            if mode_key.is_some() {
                d.err(mode_key.map_or(node.pos, |e| e.key_pos), "mysql задаётся только для вида mysql", None);
            }
            let Some(name) = user else {
                if user_key.is_none() {
                    d.err(node.pos, "вид \"pgsql\" требует user", Some("пример: health: {type: pgsql, user: haproxy}".into()));
                }
                return;
            };
            if let Some(problem) = user_problem(&hc.kind, &name) {
                d.err(user_key.map_or(node.pos, |e| e.value.pos), problem, None);
            }
            hc.kind = CheckKind::Pgsql { user: name };
        }
        _ => {
            if let Some(e) = user_key {
                d.err(e.key_pos, "user задаётся только для видов mysql и pgsql", None);
            }
            if let Some(e) = mode_key {
                d.err(e.key_pos, "mysql задаётся только для вида mysql", None);
            }
        }
    }
}

/// `mysql: post41 | pre41`.
fn decode_mysql_mode(d: &mut Diags, node: &Node) -> Option<MysqlMode> {
    let t = plain(d, node, "ожидался режим mysql")?;
    match t {
        "post41" => Some(MysqlMode::Post41),
        "pre41" => Some(MysqlMode::Pre41),
        _ => {
            d.err(node.pos, format!("недопустимый режим \"{t}\""), Some("допустимо: post41, pre41".into()));
            None
        }
    }
}

fn decode_method(d: &mut Diags, node: &Node) -> Option<String> {
    let t = text(d, node)?;
    if t.is_empty() || !t.bytes().all(|b| b.is_ascii_uppercase()) {
        d.err(node.pos, format!("недопустимый метод \"{t}\""), Some("например GET или HEAD".into()));
        return None;
    }
    Some(t.to_string())
}

/// `headers: {имя: значение}` для запроса проверки.
fn decode_check_headers(d: &mut Diags, node: &Node) -> Option<Vec<(String, String)>> {
    let entries = block(d, node)?;
    let mut out = Vec::new();
    for e in entries {
        let valid = !e.key.is_empty() && e.key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
        if !valid {
            d.err(e.key_pos, format!("недопустимое имя заголовка \"{}\"", e.key), None);
            return None;
        }
        out.push((e.key.clone(), text(d, &e.value)?.to_string()));
    }
    Some(out)
}

/// `observe`: `layer4` или `layer7` (layer7 только у маршрута, где есть HTTP-ответы).
fn decode_observe(d: &mut Diags, node: &Node, tcp: bool) -> Result<Option<ObserveMode>, ()> {
    let Some(t) = plain(d, node, "ожидался режим observe") else { return Err(()) };
    match t {
        "layer4" => Ok(Some(ObserveMode::Layer4)),
        "layer7" if !tcp => Ok(Some(ObserveMode::Layer7)),
        "layer7" => {
            d.err(node.pos, "observe layer7 задаётся только для маршрута", None);
            Err(())
        }
        _ => {
            d.err(node.pos, format!("недопустимый режим \"{t}\""), Some("допустимо: layer4, layer7".into()));
            Err(())
        }
    }
}

fn decode_on_error(d: &mut Diags, node: &Node) -> Option<OnError> {
    let t = plain(d, node, "ожидался режим on_error")?;
    match t {
        "fastinter" => Some(OnError::FastInter),
        "fail-check" => Some(OnError::FailCheck),
        "sudden-death" => Some(OnError::SuddenDeath),
        "mark-down" => Some(OnError::MarkDown),
        _ => {
            d.err(
                node.pos,
                format!("недопустимый режим \"{t}\""),
                Some("допустимо: fastinter, fail-check, sudden-death, mark-down".into()),
            );
            None
        }
    }
}

fn decode_init_state(d: &mut Diags, node: &Node) -> Option<InitState> {
    let t = plain(d, node, "ожидалось состояние")?;
    match t {
        "up" => Some(InitState::Up),
        "down" => Some(InitState::Down),
        "fully-up" => Some(InitState::FullyUp),
        "fully-down" => Some(InitState::FullyDown),
        _ => {
            d.err(
                node.pos,
                format!("недопустимое состояние \"{t}\""),
                Some("допустимо: up, down, fully-up, fully-down".into()),
            );
            None
        }
    }
}

fn decode_check_kind(d: &mut Diags, node: &Node, tcp: bool) -> Option<CheckKind> {
    let t = plain(d, node, "ожидался вид проверки")?;
    match t {
        "tcp" => Some(CheckKind::Tcp),
        "redis" => Some(CheckKind::Redis),
        "smtp" => Some(CheckKind::Smtp),
        "http" if !tcp => Some(CheckKind::Http),
        "http" => {
            d.err(node.pos, "вид \"http\" задаётся только для маршрута", None);
            None
        }
        // The user and mode come from their own keys; see decode_wire_keys.
        "mysql" => Some(CheckKind::Mysql { user: None, mode: MysqlMode::Post41 }),
        "pgsql" => Some(CheckKind::Pgsql { user: String::new() }),
        "ldap" => Some(CheckKind::Ldap),
        "ssl_hello" => Some(CheckKind::SslHello),
        _ => {
            d.err(
                node.pos,
                format!("неизвестный вид проверки \"{t}\""),
                Some("допустимо: tcp, http (маршрут), redis, smtp, mysql, pgsql, ldap, ssl_hello".into()),
            );
            None
        }
    }
}
