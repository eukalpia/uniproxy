//! Проверки здоровья бэкендов: блок `health`, каналы и тайминги.

use crate::error::{Diags, Pos};
use crate::model::*;
use crate::syntax::{Entry, Kind, Node};
use crate::value;

use super::check_rules::{decode_agent, decode_expect, decode_tcp_steps, decode_vars};
use super::health_links::decode_links;
use super::track::NAME_HINT;
use super::util::{block, bool_value, fields, get, has_ctl, null_error, parse_count, plain, plain_typed, text, typed, valid_header_name, valid_ident};

const KEYS: &[&str] = &[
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
    "socks4",
    "path_fmt",
    "body",
    "body_fmt",
    "vars",
    "send_state",
    "h2",
    "service",
    "then",
    "comment",
    "version",
    "udp",
    "dns",
    "external",
    "port_expr",
    "alpn",
    "send_comment",
    "reuse",
];
/// What only an HTTP check has: any of them makes it one, unless `type` says something else.
pub(super) const HTTP_KEYS: &[&str] = &["path", "path_fmt", "method", "host", "headers", "expect", "disable_on_404", "body", "body_fmt", "vars", "send_state", "version", "send_comment", "reuse"];

pub(super) fn default_http_health() -> HealthCheck {
    HealthCheck::default()
}

pub(super) fn default_tcp_health() -> HealthCheck {
    HealthCheck::tcp()
}

/// Проверка здоровья. `off` выключает, блок задаёт поля. `tcp`: у TCP-listener вид по умолчанию —
/// соединение.
pub(super) fn decode_health(d: &mut Diags, node: &Node, tcp: bool, named: &[Named]) -> Option<HealthCheck> {
    let mut hc = if tcp {
        default_tcp_health()
    } else {
        default_http_health()
    };
    match &node.kind {
        Kind::Scalar { text, .. } if text == "off" => {
            hc.enabled = false;
            Some(hc)
        }
        Kind::Scalar { text, .. } => lookup(d, named, text, node.pos).map(|n| n.check.clone()),
        Kind::Map(_) => {
            let entries = fields(d, node, KEYS)?;
            if let Some(e) = get(entries, "path") {
                let p = path_plain(d, &e.value);
                if let Some(p) = p {
                    hc.path = Some(p);
                }
            }
            if let Some(e) = get(entries, "path_fmt") {
                if get(entries, "path").is_some() {
                    d.err(e.key_pos, "path и path_fmt вместе не задаются", None);
                } else {
                    hc.path_fmt = text(d, &e.value).map(str::to_string);
                }
            }
            hc.body = decode_body(d, entries);
            if let Some(e) = get(entries, "send_state") {
                hc.send_state = bool_value(d, &e.value).unwrap_or(false);
            }
            if let Some(e) = get(entries, "h2") {
                hc.h2 = bool_value(d, &e.value).unwrap_or(false);
            }
            if let Some(e) = get(entries, "vars") {
                hc.vars = decode_vars(d, &e.value).unwrap_or_default();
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
            super::health_udp::decode_udp_keys(d, entries, &mut hc);
            super::health_external::decode_external(d, entries, &mut hc);
            hc.then = decode_links(d, entries, &hc.kind);
            if let Some(e) = get(entries, "comment") {
                hc.comment = text(d, &e.value).map(str::to_string);
            }
            if let Some(e) = get(entries, "version") {
                hc.version = http_version(d, &e.value);
            }
            if let Some(e) = get(entries, "send_comment") {
                hc.send_comment = text(d, &e.value).map(str::to_string);
            }
            if let Some(e) = get(entries, "alpn") {
                hc.alpn = super::health_links::alpn(d, &e.value);
            }
            hc.port_expr = super::health_links::port_expr(d, entries);
            if let Some(e) = get(entries, "reuse") {
                hc.reuse = bool_value(d, &e.value).unwrap_or(false);
                if hc.reuse && !hc.then.is_empty() {
                    d.err(e.key_pos, "reuse и then вместе не задаются: у такой проверки несколько соединений", None);
                }
            }
            if hc.path.as_deref() == Some("*") && hc.method != "OPTIONS" {
                d.err(node.pos, "path: \"*\" бывает только с method: OPTIONS", None);
            }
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

/// `version`: the HTTP version of the request line. UniProxy sends HTTP/1.0 or HTTP/1.1.
pub(super) fn http_version(d: &mut Diags, node: &Node) -> Option<String> {
    let v = text(d, node)?;
    match v {
        "HTTP/1.0" | "HTTP/1.1" => Some(v.to_string()),
        _ => {
            d.err(node.pos, "version: UniProxy шлёт HTTP/1.0 или HTTP/1.1", None);
            None
        }
    }
}

/// `body` (text) or `body_fmt` (a log-format string); both at once is an error.
pub(super) fn decode_body(d: &mut Diags, entries: &[Entry]) -> Option<HttpBody> {
    match (get(entries, "body"), get(entries, "body_fmt")) {
        (Some(e), None) => text(d, &e.value).map(|t| HttpBody::Text(t.to_string())),
        (None, Some(e)) => text(d, &e.value).map(|t| HttpBody::Fmt(t.to_string())),
        (Some(e), Some(_)) => {
            d.err(e.key_pos, "body и body_fmt вместе не задаются", None);
            None
        }
        (None, None) => None,
    }
}

pub(super) fn path_plain(d: &mut Diags, node: &Node) -> Option<String> {
    let p = text(d, node)?;
    if !p.starts_with('/') && p != "*" {
        d.err(node.pos, "путь должен начинаться с \"/\"", Some("* — это весь сервер, при method: OPTIONS".into()));
        return None;
    }
    if has_ctl(p) || p.contains(' ') {
        d.err(node.pos, "в пути запроса не бывает пробелов и управляющих символов", Some("пробел пишется %20".into()));
        return None;
    }
    Some(p.to_string())
}

pub(super) fn count_at_least_one(d: &mut Diags, node: &Node, name: &str) -> Option<u32> {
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
    decode_kind(d, entries, hc);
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
        if hc.host.as_deref().is_some_and(|h| has_ctl(h) || (h.contains(' ') && !h.contains("%["))) {
            d.err(e.value.pos, "в host не бывает пробелов и управляющих символов", None);
        }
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
    if let Some(e) = get(entries, "socks4") {
        hc.socks4 = bool_value(d, &e.value);
    }
}

/// A check of the section `checks`: `health` of a route or a TCP listener and `check` of a server
/// can name it.
pub(super) struct Named {
    name: String,
    check: HealthCheck,
    /// It says itself what kind of check it is ([`names_a_kind`]).
    of_a_kind: bool,
}

/// The check called `name`; without one an error at `pos`.
fn lookup<'a>(d: &mut Diags, named: &'a [Named], name: &str, pos: Pos) -> Option<&'a Named> {
    let found = named.iter().find(|n| n.name == name);
    if found.is_none() {
        d.err(pos, format!("проверки \"{name}\" нет в разделе checks"), Some("допустимо: off, имя из раздела checks или блок".into()));
    }
    found
}

/// The section `checks`. A check that does not say its kind is an HTTP check.
pub(super) fn decode_named_checks(d: &mut Diags, node: &Node) -> Vec<Named> {
    let mut named = Vec::new();
    // The YAML reader has refused a repeated key already.
    for e in block(d, node).unwrap_or_default() {
        if e.key == "off" || !valid_ident(&e.key) {
            d.err(e.key_pos, format!("неверное имя проверки: \"{}\"", e.key), Some(format!("{NAME_HINT}; off — это «не проверять»")));
            continue;
        }
        if let Some(check) = decode_health(d, &e.value, false, &[]) {
            named.push(Named { name: e.key.clone(), check, of_a_kind: names_a_kind(&e.value, &[]) });
        }
    }
    named
}

/// `check: NAME` of a server that speaks HTTP/2 or does not.
pub(super) fn named_for_server(d: &mut Diags, named: &[Named], name: &str, pos: Pos, http2: bool) -> Option<HealthCheck> {
    let of = lookup(d, named, name, pos)?;
    Some(if http2 && !of.of_a_kind { by_connection(of.check.clone()) } else { of.check.clone() })
}

/// Servers that speak HTTP/2 are checked with a connection, unless the configuration names a kind
/// of check itself: the usual `GET /` is HTTP/1.1, which they need not know.
pub(super) fn by_connection(mut check: HealthCheck) -> HealthCheck {
    if check.kind == CheckKind::Http {
        check.kind = CheckKind::Tcp;
        check.path = None;
    }
    for link in &mut check.then {
        link.probe = by_connection(link.probe.clone());
    }
    check
}

/// Whether `health` says what kind of check it is.
pub(super) fn names_a_kind(health: &Node, named: &[Named]) -> bool {
    match &health.kind {
        Kind::Map(entries) => ["type", "tcp", "udp", "dns", "external"].iter().chain(HTTP_KEYS).any(|k| get(entries, k).is_some()),
        Kind::Scalar { text, .. } => named.iter().any(|n| n.name == *text && n.of_a_kind),
        _ => false,
    }
}

/// The kind of check, by `type` or by the keys that only one kind has. Such a key in a check of
/// another kind is an error.
fn decode_kind(d: &mut Diags, entries: &[Entry], hc: &mut HealthCheck) {
    let of_http = HTTP_KEYS.iter().find_map(|k| get(entries, k));
    let of_tcp = get(entries, "tcp");
    let kind = match get(entries, "type") {
        Some(e) => decode_check_kind(d, &e.value),
        None if of_tcp.is_some() => Some(CheckKind::Tcp),
        None if of_http.is_some() => Some(CheckKind::Http),
        None => Some(hc.kind.clone()),
    };
    let Some(kind) = kind else { return };
    for (key, its) in [(of_http, CheckKind::Http), (of_tcp, CheckKind::Tcp)] {
        if let Some(e) = key.filter(|_| kind != its) {
            let name = if its == CheckKind::Http { "http" } else { "tcp" };
            d.err(e.key_pos, format!("{} задаётся только для вида {name}", e.key), None);
        }
    }
    hc.kind = kind;
}

/// An IP address for a check: `addr: 10.0.0.9` or `addr: "[::1]"`.
pub(super) fn check_addr(d: &mut Diags, node: &Node) -> Option<std::net::IpAddr> {
    let t = text(d, node)?;
    match t.trim_start_matches('[').trim_end_matches(']').parse() {
        Ok(ip) => Some(ip),
        Err(_) => {
            d.err(node.pos, format!("addr проверки должен быть IP-адресом, а не \"{t}\""), None);
            None
        }
    }
}

/// `user` и `mysql`: данные для входа в проверках mysql и pgsql (tcpcheck.c). Ключи других видов — ошибка.
/// Пустой или слишком длинный `user` не попадает в пакет: проверка отказывает при декодировании.
fn decode_wire_keys(d: &mut Diags, node: &Node, entries: &[Entry], hc: &mut HealthCheck) {
    if let Some(e) = get(entries, "service") {
        match hc.kind.clone() {
            CheckKind::Grpc { .. } => match text(d, &e.value) {
                // One length byte in the message: the name is at most 127 bytes.
                Some(name) if name.len() <= 127 => hc.kind = CheckKind::Grpc { service: name.to_string() },
                Some(_) => d.err(e.value.pos, "service длиннее 127 байт", None),
                None => {}
            },
            _ => d.err(e.key_pos, "service задаётся только для вида grpc", None),
        }
    }
    if hc.h2 && !matches!(hc.kind, CheckKind::Http | CheckKind::Grpc { .. }) {
        d.err(node.pos, "h2 задаётся только для HTTP-проверки и grpc", None);
    }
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

pub(super) fn decode_method(d: &mut Diags, node: &Node) -> Option<String> {
    let t = text(d, node)?;
    if t.is_empty() || !t.bytes().all(|b| b.is_ascii_uppercase()) {
        d.err(node.pos, format!("недопустимый метод \"{t}\""), Some("например GET или HEAD".into()));
        return None;
    }
    Some(t.to_string())
}

/// `headers: {имя: значение}` для запроса проверки.
pub(super) fn decode_check_headers(d: &mut Diags, node: &Node) -> Option<Vec<(String, String)>> {
    let entries = block(d, node)?;
    let mut out = Vec::new();
    for e in entries {
        if !valid_header_name(&e.key) {
            d.err(e.key_pos, format!("недопустимое имя заголовка \"{}\"", e.key), None);
            return None;
        }
        let value = text(d, &e.value)?;
        if has_ctl(value) {
            d.err(e.value.pos, "в значении заголовка не бывает управляющих символов", None);
            return None;
        }
        out.push((e.key.clone(), value.to_string()));
    }
    Some(out)
}

/// `observe`: `layer4` или `layer7` (layer7 только у маршрута, где есть HTTP-ответы).
pub(super) fn decode_observe(d: &mut Diags, node: &Node, tcp: bool) -> Result<Option<ObserveMode>, ()> {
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

pub(super) fn decode_on_error(d: &mut Diags, node: &Node) -> Option<OnError> {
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

pub(super) fn decode_init_state(d: &mut Diags, node: &Node) -> Option<InitState> {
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

fn decode_check_kind(d: &mut Diags, node: &Node) -> Option<CheckKind> {
    let t = plain(d, node, "ожидался вид проверки")?;
    match t {
        "tcp" => Some(CheckKind::Tcp),
        "redis" => Some(CheckKind::Redis),
        "smtp" => Some(CheckKind::Smtp),
        "http" => Some(CheckKind::Http),
        // The user and mode come from their own keys; see decode_wire_keys.
        "mysql" => Some(CheckKind::Mysql { user: None, mode: MysqlMode::Post41 }),
        "pgsql" => Some(CheckKind::Pgsql { user: String::new() }),
        "ldap" => Some(CheckKind::Ldap),
        "ssl_hello" => Some(CheckKind::SslHello),
        "grpc" => Some(CheckKind::Grpc { service: String::new() }),
        "spop" => Some(CheckKind::Spop),
        // What is sent and what is expected come from their own keys; see health_udp.
        "udp" => Some(CheckKind::Udp { send: Vec::new(), begins: Vec::new(), contains: Vec::new() }),
        "dns" => Some(CheckKind::Dns { name: String::new() }),
        // See health_external.
        "external" => Some(CheckKind::External { command: String::new(), path: String::new() }),
        _ => {
            d.err(
                node.pos,
                format!("неизвестный вид проверки \"{t}\""),
                Some("допустимо: tcp, http, redis, smtp, mysql, pgsql, ldap, ssl_hello, grpc, spop, udp, dns, external".into()),
            );
            None
        }
    }
}
