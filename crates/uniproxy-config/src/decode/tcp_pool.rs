//! Пул TCP-listener-а: серверы и то, что HAProxy хранит в backend. Маршрут берёт у слушателя всё,
//! чего сам не задал: здесь это одно место.

use crate::error::{Diags, Pos};
use crate::model::*;
use crate::syntax::{Entry, Node};
use crate::value;

use super::backend::{Around, decode_backend_tls, decode_backends};
use super::health::{Named, decode_health, default_tcp_health};
use super::mail::{AlertsPatch, complete, decode_alerts};
use super::proxy::{check_minconn, check_server_names};
use super::server_check::check_server_checks;
use super::server_socket;
use super::util::{bool_value, get, plain_typed, text, typed};

/// Of `return`.
const MOST_TEXT: usize = 64 * 1024;

/// Ключи, которые задают пул: у листенера они делают пул по умолчанию, у маршрута — его пул.
pub(super) const POOL_KEYS: &[&str] = &[
    "to",
    "return",
    "pass",
    "server_state",
    "balance",
    "hash",
    "health",
    "backend_tls",
    "server_socket",
    "stick",
    "use_server",
    "force_persist",
    "persist",
    "redispatch",
    "allbackups",
    "fullconn",
    "persist_rdp_cookie",
    "send_proxy",
    "retries",
    "abort_on_close",
    "alerts",
];

/// `send_proxy` of the servers of a pool. A route without it takes the listener's `inherited`.
pub(super) fn decode_send_proxy(d: &mut Diags, entries: &[Entry], inherited: ProxyProtocol) -> Option<ProxyProtocol> {
    match get(entries, "send_proxy") {
        Some(e) => typed(d, &e.value, value::parse_proxy_protocol),
        None => Some(inherited),
    }
}

/// `return` or `pass`, which take the place of `to` and of all that belongs to servers. `Some(None)`: neither.
pub(super) fn decode_instead(d: &mut Diags, entries: &[Entry]) -> Option<Option<Instead>> {
    let (key, e) = match (get(entries, "return"), get(entries, "pass")) {
        (None, None) => return Some(None),
        (Some(_), Some(e)) => {
            d.err(e.key_pos, "return и pass нельзя использовать вместе", None);
            return None;
        }
        (Some(e), None) => ("return", e),
        (None, Some(e)) => ("pass", e),
    };
    // (The routes of a listener take from it what they do not say themselves.)
    let for_routes = get(entries, "routes").is_some();
    if let Some(other) = POOL_KEYS.iter().filter(|k| !["return", "pass"].contains(k) && (!for_routes || **k == "to")).find_map(|k| get(entries, k)) {
        d.err(other.key_pos, format!("ключ \"{}\" нельзя использовать вместе с {key}: серверов здесь нет", other.key), None);
        return None;
    }
    let given = text(d, &e.value)?;
    if given.len() > MOST_TEXT {
        d.err(e.value.pos, "return: текст не длиннее 64k", None);
        return None;
    }
    let text = RuleText { text: given.to_owned(), file: d.file().to_string(), line: e.value.pos.line, col: e.value.pos.col };
    Some(Some(if key == "return" { Instead::Return(text) } else { Instead::Pass(text) }))
}

/// Every `pass` names an HTTP address that there is, and gives it the bytes as they came. `web`: whether
/// there is `listen.http`, and `listen.https`.
pub(super) fn check_passes(d: &mut Diags, tcp: &[(TcpListener, Pos)], (web, more): ([bool; 2], &[(MoreListen, Pos)]), has_sites: bool) {
    for (t, _) in tcp {
        for to in t.pools().filter_map(|p| if let Some(Instead::Pass(to)) = &p.instead { Some(to) } else { None }) {
            let pos = Pos { line: to.line, col: to.col };
            let known = match to.text.as_str() {
                "http" => web[0],
                "https" => web[1],
                name => more.iter().any(|(m, _)| m.name == name),
            };
            if !known || !has_sites {
                d.err(pos, format!("pass: нет адреса \"{}\"", to.text), Some("http, https или имя из listen.more, и на нём должны быть сайты".into()));
            } else if t.tls.is_some() {
                d.err(pos, "pass: у этого слушателя свой tls, а адрес HTTP ждёт байты клиента", Some("уберите tls: рукопожатие проведёт тот адрес".into()));
            }
        }
    }
}

/// Builds one pool from the keys of its block. `to` is its servers; `None` is a listener with
/// routes and no default servers. A route passes the listener's pool as `inherited`; the keys it
/// does not set are taken from there. `timeouts` are decoded by the caller, who knows the block.
pub(super) fn decode_pool(
    d: &mut Diags,
    pos: Pos,
    entries: &[Entry],
    named: &[Named],
    to: Option<&Node>,
    inherited: Option<&TcpPool>,
    (send_proxy, timeouts): (ProxyProtocol, TcpTimeouts),
) -> Option<TcpPool> {
    let backend_tls = match get(entries, "backend_tls") {
        Some(e) => decode_backend_tls(d, &e.value, BackendTls::default()),
        None => Some(inherited.map_or_else(BackendTls::default, |p| p.backend_tls.clone())),
    };
    let server_socket = match get(entries, "server_socket") {
        Some(_) => server_socket::of_route(d, entries),
        None => Some(inherited.map_or_else(ServerSocket::default, |p| p.server_socket.clone())),
    };
    let around = Around {
        send_proxy,
        tls: backend_tls.clone().unwrap_or_default(),
        socket: server_socket.clone().unwrap_or_default(),
        named,
    };
    let instead = decode_instead(d, entries);
    let backends = match to {
        Some(n) => decode_backends(d, n, &around).and_then(|list| {
            // What the TCP pools do not do is an error, not a key without effect. `maxqueue` is for
            // clients that belong to a server, and nothing ties them to one here.
            if list.iter().any(|b| b.track.is_some() || b.maxqueue > 0 || !matches!(b.cookie, ServerCookie::Derived) || b.pool_name.is_some() || b.redirect.is_some()) {
                d.err(pos, "track, maxqueue, cookie, pool_name и redirect у сервера tcp не поддерживаются: только HTTP-маршруты", None);
                return None;
            }
            if let Some(app) = list.iter().find_map(|b| b.app) {
                d.err(pos, format!("{}:// — только для HTTP-маршрутов", app.name()), None);
                return None;
            }
            Some(list)
        }),
        None => Some(Vec::new()),
    };

    let balance = match get(entries, "balance") {
        Some(e) => super::tcp::decode_tcp_balance(d, &e.value),
        None => Some(inherited.map_or(Balance::RoundRobin, |p| p.balance.clone())),
    };
    let hash = match get(entries, "hash") {
        Some(e) => super::hash::decode_hash(d, &e.value),
        None => Some(inherited.map_or_else(HashConfig::default, |p| p.hash)),
    };
    let health = match get(entries, "health") {
        Some(e) => decode_health(d, &e.value, true, named),
        None => Some(inherited.map_or_else(default_tcp_health, |p| p.health.clone())),
    };
    // `stick`, `use_server`, `force_persist` and `persist_rdp_cookie` name servers and table ids of
    // their own pool: a route does not take them from the listener, only what it writes itself.
    let stick = match get(entries, "stick") {
        Some(e) => super::rules::decode_rule_list(d, &e.value),
        None => Some(Vec::new()),
    };
    let use_server = match get(entries, "use_server") {
        Some(e) => super::proxy::decode_use_server(d, &e.value),
        None => Some(Vec::new()),
    };
    let force_persist = match get(entries, "force_persist") {
        Some(e) => super::proxy::decode_conditions(d, &e.value),
        None => Some(Vec::new()),
    };
    let persist = match get(entries, "persist") {
        Some(e) => bool_value(d, &e.value),
        None => Some(inherited.is_some_and(|p| p.persist)),
    };
    let redispatch = match get(entries, "redispatch") {
        Some(e) => super::proxy::decode_redispatch(d, &e.value),
        None => Some(inherited.and_then(|p| p.redispatch)),
    };
    let persist_rdp_cookie = match get(entries, "persist_rdp_cookie") {
        Some(e) => super::tcp::decode_rdp_name(d, &e.value),
        None => Some(None),
    };
    let allbackups = match get(entries, "allbackups") {
        Some(e) => bool_value(d, &e.value),
        None => Some(inherited.is_some_and(|p| p.allbackups)),
    };
    let fullconn = match get(entries, "fullconn") {
        Some(e) => typed(d, &e.value, value::parse_max_connections).map(Some),
        None => Some(inherited.and_then(|p| p.fullconn)),
    };
    let retries = match get(entries, "retries") {
        Some(e) => plain_typed(d, &e.value, "ожидалось целое число", value::parse_retries),
        None => Some(inherited.map_or(3, |p| p.retries)),
    };
    let abort_on_close = match get(entries, "abort_on_close") {
        Some(e) => bool_value(d, &e.value),
        None => Some(inherited.is_some_and(|p| p.abort_on_close)),
    };
    let alerts = match get(entries, "alerts") {
        Some(e) => decode_alerts(d, &e.value).and_then(|own| complete(d, &own, &AlertsPatch::default())),
        None => Some(inherited.and_then(|p| p.alerts.clone())),
    };

    let (backends, health) = (backends?, health?);
    if let Some(list) = use_server.as_ref()
        && !check_server_names(d, &backends, list, pos)
    {
        return None;
    }
    if !check_minconn(d, &backends, pos) {
        return None;
    }
    if !check_server_checks(d, &backends, &health, pos) {
        return None;
    }
    if backends.iter().any(|b| b.check.as_ref().is_some_and(|c| c.observe == Some(Some(ObserveMode::Layer7)))) {
        d.err(pos, "observe: layer7 смотрит на ответы HTTP, а у TCP-listener их нет: здесь только layer4", None);
        return None;
    }
    let server_state = match get(entries, "server_state") {
        Some(e) => super::proxy::decode_pool_state(d, &e.value)?,
        None => inherited.map_or(PoolState::Global, |p| p.server_state.clone()),
    };
    Some(TcpPool {
        backends,
        instead: instead?,
        server_state,
        balance: balance?,
        hash: hash?,
        health,
        timeouts,
        backend_tls: backend_tls?,
        allbackups: allbackups?,
        fullconn: fullconn?,
        persist_rdp_cookie: persist_rdp_cookie?,
        use_server: use_server?,
        force_persist: force_persist?,
        persist: persist?,
        redispatch: redispatch?,
        stick: stick?,
        retries: retries?,
        abort_on_close: abort_on_close?,
        server_socket: server_socket?,
        alerts: alerts?,
    })
}
