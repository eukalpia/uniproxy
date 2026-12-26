//! Настройки прокси маршрута: очереди, повторы, `use_server`, `redispatch`.

use crate::error::{Diags, Pos};
use crate::model::*;
use crate::syntax::{Entry, Kind, Node};
use crate::value;

use super::backend::{Around, decode_backend_tls, decode_backends};
use super::cookie::decode_cookie;
use super::fastcgi::{check_route, decode_use};
use super::hash::decode_hash;
use super::mail::{AlertsPatch, complete, decode_alerts};
use super::rules::decode_rule_list;
use super::health::{Named, by_connection, decode_health, default_http_health, names_a_kind};
use super::server_check::check_server_checks;
use super::server_socket;
use super::timeouts::{decode_http_timeouts, default_timeouts};
use super::util::{bool_value, get, plain_or_text_balance, plain_typed, text, typed};

/// The route's own proxy. `files`: what is on the disk is served before the servers.
pub(super) fn decode_proxy(d: &mut Diags, entries: &[Entry], to: &Entry, named: &[Named], inherited: &AlertsPatch, files: Option<Files>) -> Option<Action> {
    let backend_tls = match get(entries, "backend_tls") {
        Some(e) => decode_backend_tls(d, &e.value, BackendTls::default()),
        None => Some(BackendTls::default()),
    };
    let server_socket = server_socket::of_route(d, entries);
    let around = Around {
        send_proxy: ProxyProtocol::Off,
        tls: backend_tls.clone().unwrap_or_default(),
        socket: server_socket.clone().unwrap_or_default(),
        named,
    };
    let backends = decode_backends(d, &to.value, &around);
    let ident = super::server_ids::ident_of(d, entries);
    let own = match get(entries, "alerts") {
        Some(e) => decode_alerts(d, &e.value),
        None => Some(AlertsPatch::default()),
    };
    let alerts = match own {
        Some(own) => complete(d, &own, inherited),
        None => None,
    };
    let balance = match get(entries, "balance") {
        Some(e) => plain_or_text_balance(d, &e.value).and_then(|b| match b {
            Balance::RdpCookie(_) => {
                d.err(e.value.pos, "balance rdp-cookie: только в tcp, у HTTP-маршрута нет RDP-cookie", None);
                None
            }
            Balance::Hash(_) => {
                d.err(e.value.pos, "balance hash <выражение>: пока только в tcp; в HTTP здесь uri, url_param, hdr(<имя>)", None);
                None
            }
            other => Some(other),
        }),
        None => Some(Balance::RoundRobin),
    };
    let hash = match get(entries, "hash") {
        Some(e) => decode_hash(d, &e.value),
        None => Some(HashConfig::default()),
    };
    let health = match get(entries, "health") {
        Some(e) => decode_health(d, &e.value, false, named),
        None => Some(default_http_health()),
    };
    let timeouts = match get(entries, "timeouts") {
        Some(e) => decode_http_timeouts(d, &e.value),
        None => Some(default_timeouts()),
    };
    let cookie = match get(entries, "cookie") {
        Some(e) => decode_cookie(d, &e.value).map(Some),
        None => Some(None),
    };
    let retries = match get(entries, "retries") {
        Some(e) => plain_typed(d, &e.value, "ожидалось целое число", value::parse_retries),
        None => Some(3),
    };
    let retry_on = match get(entries, "retry_on") {
        Some(e) => decode_retry_on(d, &e.value),
        None => Some(RetryOn::default()),
    };
    let redispatch = match get(entries, "redispatch") {
        Some(e) => decode_redispatch(d, &e.value),
        None => Some(None),
    };
    let persist = match get(entries, "persist") {
        Some(e) => bool_value(d, &e.value),
        None => Some(false),
    };
    let use_server = match get(entries, "use_server") {
        Some(e) => decode_use_server(d, &e.value),
        None => Some(Vec::new()),
    };
    let force_persist = match get(entries, "force_persist") {
        Some(e) => decode_conditions(d, &e.value),
        None => Some(Vec::new()),
    };
    let ignore_persist = match get(entries, "ignore_persist") {
        Some(e) => decode_conditions(d, &e.value),
        None => Some(Vec::new()),
    };
    let be_unpublished = match get(entries, "be_unpublished") {
        Some(e) => bool_value(d, &e.value),
        None => Some(false),
    };
    let force_be_switch = match get(entries, "force_be_switch") {
        Some(e) => decode_conditions(d, &e.value),
        None => Some(Vec::new()),
    };
    let stick = match get(entries, "stick") {
        Some(e) => decode_rule_list(d, &e.value),
        None => Some(Vec::new()),
    };
    let allbackups = match get(entries, "allbackups") {
        Some(e) => bool_value(d, &e.value),
        None => Some(false),
    };
    let abort_on_close = match get(entries, "abort_on_close") {
        Some(e) => bool_value(d, &e.value),
        None => Some(true),
    };
    let prefer_last_server = match get(entries, "prefer_last_server") {
        Some(e) => bool_value(d, &e.value),
        None => Some(false),
    };
    let fullconn = match get(entries, "fullconn") {
        Some(e) => typed(d, &e.value, value::parse_max_connections).map(Some),
        None => Some(None),
    };
    let pool_max_conn = match get(entries, "pool_max_conn") {
        Some(e) => decode_pool_max_conn(d, &e.value),
        None => Some(None),
    };
    let pool_purge_delay = match get(entries, "pool_purge_delay") {
        Some(e) => typed(d, &e.value, value::parse_duration).map(Some),
        None => Some(None),
    };
    let server_state = match get(entries, "server_state") {
        Some(e) => decode_pool_state(d, &e.value),
        None => Some(PoolState::Global),
    };
    let max_keep_alive_queue = match get(entries, "max_keep_alive_queue") {
        Some(e) => decode_max_keep_alive_queue(d, &e.value),
        None => Some(None),
    };
    let checkcache = match get(entries, "checkcache") {
        Some(e) => bool_value(d, &e.value),
        None => Some(false),
    };
    let backends = backends?;
    let (use_server, force_persist, ignore_persist, stick) = (use_server?, force_persist?, ignore_persist?, stick?);
    let (be_unpublished, force_be_switch) = (be_unpublished?, force_be_switch?);
    let (allbackups, prefer_last_server, fullconn, pool_max_conn, pool_purge_delay) =
        (allbackups?, prefer_last_server?, fullconn?, pool_max_conn?, pool_purge_delay?);
    let its_kind = get(entries, "health").is_some_and(|e| names_a_kind(&e.value, named));
    let fastcgi = match get(entries, "fastcgi") {
        Some(e) => Some(decode_use(d, e)?),
        None => None,
    };
    let no_http1 = fastcgi.is_some() || backends.iter().any(|b| b.http2);
    let health = health.map(|h| if no_http1 && !its_kind { by_connection(h) } else { h });
    if let (Some(used), Some(h)) = (&fastcgi, &health) {
        check_route(d, used, &backends, h);
    }
    if let Some(h) = &health
        && !check_server_checks(d, &backends, h, to.value.pos)
    {
        return None;
    }
    if !check_proxy_targets(d, &backends, &use_server, to.value.pos) {
        return None;
    }
    let alerts = alerts?;
    Some(Action::Proxy(Proxy {
        ident: ident?,
        alerts,
        fastcgi,
        files,
        backends,
        allbackups,
        abort_on_close: abort_on_close?,
        prefer_last_server,
        fullconn,
        pool_max_conn,
        pool_purge_delay,
        max_keep_alive_queue: max_keep_alive_queue?,
        server_state: server_state?,
        checkcache: checkcache?,
        use_server,
        force_persist,
        ignore_persist,
        be_unpublished,
        force_be_switch,
        balance: balance?,
        hash: hash?,
        health: health?,
        timeouts: timeouts?,
        backend_tls: backend_tls?,
        server_socket: server_socket?,
        cookie: cookie?,
        retries: retries?,
        retry_on: retry_on?,
        redispatch: redispatch?,
        persist: persist?,
        stick,
    }))
}

/// Проверки бэкендов маршрута: `minconn` и имена серверов в `use_server`. Первая ошибка останавливает проверку.
fn check_proxy_targets(d: &mut Diags, backends: &[Backend], use_server: &[UseServer], pos: Pos) -> bool {
    check_minconn(d, backends, pos) && check_server_names(d, backends, use_server, pos)
}

/// `use_server`: строки `имя`, `имя if <условие>`, `имя unless <условие>`.
pub(super) fn decode_use_server(d: &mut Diags, node: &Node) -> Option<Vec<UseServer>> {
    let items: Vec<&Node> = match &node.kind {
        Kind::Seq(items) => items.iter().collect(),
        _ => vec![node],
    };
    let mut out = Vec::new();
    let mut ok = true;
    for item in items {
        let t = text(d, item)?;
        let (server, rest) = t.split_at(end_of_name(t));
        let (server, rest) = (server.to_string(), Some(rest.trim()).filter(|r| !r.is_empty()));
        if server.is_empty() {
            d.err(item.pos, "use_server: не указан сервер", None);
            ok = false;
            continue;
        }
        let cond = match rest {
            None => None,
            Some(r) if r.starts_with("if ") || r.starts_with("unless ") => Some(r.to_string()),
            Some(r) => {
                d.err(item.pos, format!("use_server: после имени сервера ждали if или unless, а не \"{r}\""), None);
                ok = false;
                None
            }
        };
        out.push(UseServer { server, cond });
    }
    ok.then_some(out)
}

/// Where the first word ends. A space between the brackets of `%[...]` belongs to it.
fn end_of_name(text: &str) -> usize {
    let mut open = 0_usize;
    for (at, c) in text.char_indices() {
        match c {
            '[' => open += 1,
            ']' => open = open.saturating_sub(1),
            c if c.is_whitespace() && open == 0 => return at,
            _ => {}
        }
    }
    text.len()
}

/// `force_persist` / `ignore_persist` / `force_be_switch`: каждая строка — `if <условие>` или `unless <условие>`.
pub(super) fn decode_conditions(d: &mut Diags, node: &Node) -> Option<Vec<String>> {
    let items: Vec<&Node> = match &node.kind {
        Kind::Seq(items) => items.iter().collect(),
        _ => vec![node],
    };
    let mut out = Vec::new();
    let mut ok = true;
    for item in items {
        let t = text(d, item)?.trim();
        if t.starts_with("if ") || t.starts_with("unless ") {
            out.push(t.to_string());
        } else {
            d.err(item.pos, format!("условие должно начинаться с if или unless: \"{t}\""), None);
            ok = false;
        }
    }
    ok.then_some(out)
}

/// `pool_max_conn`: `-1` — без лимита (`None`), `0` и больше — лимит.
fn decode_pool_max_conn(d: &mut Diags, node: &Node) -> Option<Option<u32>> {
    let t = text(d, node)?;
    match t.parse::<i64>() {
        Ok(-1) => Some(None),
        Ok(n) if (0..=i64::from(u32::MAX)).contains(&n) => Some(Some(n as u32)),
        _ => {
            d.err(node.pos, format!("pool_max_conn: ожидалось -1 или целое число от 0, а не \"{t}\""), None);
            None
        }
    }
}

/// `server_state: global | off | <файл>`: where the state of the servers is read from. A relative
/// path is relative to the directory of the configuration.
pub(super) fn decode_pool_state(d: &mut Diags, node: &Node) -> Option<PoolState> {
    let t = text(d, node)?;
    match t {
        "global" => Some(PoolState::Global),
        "off" => Some(PoolState::Off),
        "" => {
            d.err(node.pos, "server_state: пустой путь", None);
            None
        }
        file => Some(PoolState::File(file.into())),
    }
}

/// `max_keep_alive_queue`: `-1` — без лимита (`None`), `0` и больше — сколько запросов могут ждать.
fn decode_max_keep_alive_queue(d: &mut Diags, node: &Node) -> Option<Option<u32>> {
    let t = text(d, node)?;
    match t.parse::<i64>() {
        Ok(-1) => Some(None),
        Ok(n) if (0..=i64::from(u32::MAX)).contains(&n) => Some(Some(n as u32)),
        _ => {
            d.err(node.pos, format!("max_keep_alive_queue: ожидалось -1 или целое число от 0, а не \"{t}\""), None);
            None
        }
    }
}

/// `minconn` требует `max_connections` не меньше. Без `fullconn` берётся автоматическое значение.
pub(super) fn check_minconn(d: &mut Diags, backends: &[Backend], pos: Pos) -> bool {
    let mut ok = true;
    for b in backends {
        if let Some(min) = b.minconn {
            match b.max_connections {
                Some(max) if min <= max => {}
                Some(max) => {
                    d.err(pos, format!("minconn {min} больше max_connections {max}"), None);
                    ok = false;
                }
                None => {
                    d.err(pos, "minconn имеет смысл только с max_connections", None);
                    ok = false;
                }
            }
        }
    }
    ok
}

/// Backend names are unique in a route, and every `use_server` names one of them.
pub(super) fn check_server_names(d: &mut Diags, backends: &[Backend], use_server: &[UseServer], pos: Pos) -> bool {
    let mut ok = true;
    let mut seen: Vec<&str> = Vec::new();
    for name in backends.iter().filter_map(|b| b.name.as_deref()) {
        if seen.contains(&name) {
            d.err(pos, format!("имя сервера \"{name}\" уже есть в этом маршруте"), None);
            ok = false;
        }
        seen.push(name);
    }
    for u in use_server.iter().filter(|u| !u.by_format()) {
        if !seen.contains(&u.server.as_str()) {
            d.err(pos, format!("use_server: нет бэкенда с именем \"{}\"", u.server), Some("задайте name: у бэкенда в to".into()));
            ok = false;
        }
    }
    ok
}

/// `retry_on`: список слов через пробел или YAML-список. `none` — без повторов вовсе.
fn decode_retry_on(d: &mut Diags, node: &Node) -> Option<RetryOn> {
    let mut words: Vec<String> = Vec::new();
    match &node.kind {
        Kind::Seq(items) => {
            for item in items {
                words.push(text(d, item)?.to_string());
            }
        }
        _ => words.push(text(d, node)?.to_string()),
    }
    let tokens: Vec<String> = words.iter().flat_map(|w| w.split_whitespace().map(str::to_string)).collect();
    if tokens.is_empty() {
        d.err(node.pos, "retry-on пуст", None);
        return None;
    }
    if tokens.iter().any(|t| t == "none") && tokens.len() > 1 {
        d.err(node.pos, "none нельзя сочетать с другими значениями retry_on", None);
        return None;
    }
    let mut r = RetryOn {
        conn_failure: false,
        empty_response: false,
        safe_empty_response: false,
        junk_response: false,
        response_timeout: false,
        zero_rtt_rejected: false,
        statuses: Vec::new(),
    };
    let mut ok = true;
    for t in &tokens {
        match t.as_str() {
            "none" => {}
            "conn-failure" => r.conn_failure = true,
            "empty-response" => r.empty_response = true,
            "safe-empty-response" => r.safe_empty_response = true,
            "junk-response" => r.junk_response = true,
            "response-timeout" => r.response_timeout = true,
            "0rtt-rejected" => r.zero_rtt_rejected = true,
            "all-retryable-errors" => {
                r.conn_failure = true;
                r.empty_response = true;
                r.junk_response = true;
                r.response_timeout = true;
                r.zero_rtt_rejected = true;
            }
            code => match code.parse::<u16>() {
                Ok(c) if RETRY_STATUSES.contains(&c) => {
                    if !r.statuses.contains(&c) {
                        r.statuses.push(c);
                    }
                }
                _ => {
                    d.err(
                        node.pos,
                        format!("неизвестное значение retry_on \"{t}\""),
                        Some("допустимо: none, conn-failure, safe-empty-response, empty-response, junk-response, response-timeout, 0rtt-rejected, all-retryable-errors или код 401, 403, 404, 408, 425, 429, 500, 501, 502, 503, 504".into()),
                    );
                    ok = false;
                }
            },
        }
    }
    ok.then_some(r)
}

/// Коды статуса, на которых HAProxy повторяет (`retry-on <код>`).
const RETRY_STATUSES: &[u16] = &[401, 403, 404, 408, 425, 429, 500, 501, 502, 503, 504];

/// `redispatch: true | false | <целое>`. `true` — на последнем повторе (-1), целое — интервал,
/// `0` и `false` — выключено.
pub(super) fn decode_redispatch(d: &mut Diags, node: &Node) -> Option<Option<i32>> {
    let t = text(d, node)?;
    match t {
        "true" => Some(Some(-1)),
        "false" => Some(None),
        _ => match t.parse::<i32>() {
            Ok(0) => Some(None),
            Ok(n) => Some(Some(n)),
            Err(_) => {
                d.err(node.pos, format!("redispatch: ожидалось true, false или целое число, не \"{t}\""), None);
                None
            }
        },
    }
}
