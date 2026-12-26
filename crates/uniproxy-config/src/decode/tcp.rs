//! Блок `tcp`: TCP-листенеры, их пулы серверов и маршруты к ним.

use crate::error::{Diags, Pos};
use crate::model::*;
use crate::syntax::{Kind, Node};
use crate::value;

use super::bandwidth::limits_first;
use super::health::Named;
use super::listen_opts::{Role, decode_listener};
use super::log::decode_site_log;
use super::proxy_from::decode_accept_proxy;
use super::rules::{decode_acls, decode_rule_list};
use super::spoe::decode_spoe_refs;
use super::tcp_pool::{decode_pool, decode_send_proxy};
use super::tcp_routes::decode_routes;
use super::timeouts::{decode_tcp_timeouts, default_client_timeouts, default_tcp_timeouts};
use super::tls::decode_tcp_tls;
use super::util::{LIST_MSG, bool_value, fields, get, null_error, plain_typed, report, required, text, typed};

/// Ключи листенера и ключи пула по умолчанию (`POOL_KEYS`), в порядке, в котором их называет ошибка.
const TCP_KEYS: &[&str] = &[
    "name",
    "id",
    "guid",
    "listen",
    "alerts",
    "to",
    "return",
    "pass",
    "balance",
    "hash",
    "health",
    "timeouts",
    "tls",
    "backend_tls",
    "server_socket",
    "acls",
    "tcp_request",
    "tcp_response",
    "stick",
    "use_server",
    "force_persist",
    "persist",
    "redispatch",
    "allbackups",
    "server_state",
    "fullconn",
    "persist_rdp_cookie",
    "accept_proxy",
    "send_proxy",
    "max_connections",
    "max_connections_per_second",
    "retries",
    "abort_on_close",
    "log",
    "dontlog_normal",
    "dontlog_null",
    "bandwidth",
    "routes",
    "spoe",
];

pub(super) fn decode_tcp_list(d: &mut Diags, node: &Node, named: &[Named], tls: &TlsPolicy) -> Vec<(TcpListener, Pos)> {
    let items = match &node.kind {
        Kind::Seq(items) => items,
        Kind::Invalid => return Vec::new(),
        Kind::Null => {
            null_error(d, node);
            return Vec::new();
        }
        Kind::Scalar { .. } | Kind::Map(_) => {
            d.err(node.pos, LIST_MSG, None);
            return Vec::new();
        }
    };
    if items.is_empty() {
        d.err(node.pos, "список tcp пуст", None);
        return Vec::new();
    }
    items
        .iter()
        .filter_map(|item| decode_tcp_listener(d, item, named, tls))
        .collect()
}

fn decode_tcp_listener(d: &mut Diags, node: &Node, named: &[Named], tls: &TlsPolicy) -> Option<(TcpListener, Pos)> {
    let entries = fields(d, node, TCP_KEYS)?;
    let listen_node = required(d, entries, node.pos, "listen");
    let to_node = get(entries, "to").map(|e| &e.value);
    let routes_node = get(entries, "routes").map(|e| &e.value);

    let listen = listen_node.and_then(|n| decode_listener(d, n, Role::Tcp).map(|(a, o)| (a, o, n.pos)));
    let ident = super::server_ids::ident_of(d, entries);
    let send_proxy = decode_send_proxy(d, entries, ProxyProtocol::Off);
    let timeouts = match get(entries, "timeouts") {
        Some(e) => decode_tcp_timeouts(d, &e.value),
        None => Some((default_tcp_timeouts(), default_client_timeouts())),
    };
    let acls = match get(entries, "acls") {
        Some(e) => decode_acls(d, &e.value),
        None => Some(Vec::new()),
    };
    let tcp_request = match get(entries, "tcp_request") {
        Some(e) => decode_rule_list(d, &e.value),
        None => Some(Vec::new()),
    };
    let tcp_request = limits_first(d, entries, "content ", tcp_request);
    let tcp_response = match get(entries, "tcp_response") {
        Some(e) => decode_rule_list(d, &e.value),
        None => Some(Vec::new()),
    };
    let spoe = match get(entries, "spoe") {
        Some(e) => decode_spoe_refs(d, &e.value),
        None => Some(Vec::new()),
    };
    let tls = match get(entries, "tls") {
        Some(e) => decode_tcp_tls(d, &e.value, tls).map(Some),
        None => Some(None),
    };
    let accept_proxy = match get(entries, "accept_proxy") {
        Some(e) => decode_accept_proxy(d, &e.value, bool_value),
        None => Some(AcceptProxy::No),
    };
    let max_connections = match get(entries, "max_connections") {
        Some(e) => plain_typed(d, &e.value, "ожидалось целое число", value::parse_max_connections),
        None => Some(100_000),
    };
    let per_second = match get(entries, "max_connections_per_second") {
        Some(e) => typed(d, &e.value, value::parse_per_second).map(Some),
        None => Some(None),
    };

    let mut flag = |key: &str, default: bool| get(entries, key).map_or(Some(default), |e| bool_value(d, &e.value));
    let dontlog_normal = flag("dontlog_normal", false);
    let dontlog_null = flag("dontlog_null", false);
    // `log: true|false`, or the log settings of the listener (see `SiteLog`).
    let (log, site_log) = match get(entries, "log") {
        None => (Some(true), Some(None)),
        Some(e) if matches!(&e.value.kind, Kind::Scalar { .. }) && matches!(text(d, &e.value), Some("true" | "false")) => (bool_value(d, &e.value), Some(None)),
        Some(e) => match decode_site_log(d, &e.value) {
            Some(s) => (Some(!s.off), Some(Some(s))),
            None => (None, None),
        },
    };

    let name = match get(entries, "name") {
        Some(e) => super::track::name_token(d, &e.value, "слушателя").map(Some),
        None => Some(None),
    };
    let (addr, listen_opts, listen_pos) = listen?;
    let send_proxy = send_proxy?;
    let (pool_timeouts, client_timeouts) = timeouts?;
    let has_other = ["return", "pass"].iter().any(|k| get(entries, k).is_some());
    if to_node.is_none() && routes_node.is_none() && !has_other {
        d.err(node.pos, "у tcp-листенера нет серверов: задайте to или routes", Some("to — серверы листенера, routes — маршруты к своим пулам".into()));
        return None;
    }
    let pool = decode_pool(d, node.pos, entries, named, to_node, None, (send_proxy, pool_timeouts))?;
    let routes = match routes_node {
        Some(n) => decode_routes(d, n, named, &pool, send_proxy)?,
        None => Vec::new(),
    };
    if !super::tcp_routes::check_uses(d, &routes) {
        return None;
    }
    Some((
        TcpListener {
            name: name?,
            ident: ident?,
            listen: addr,
            listen_opts,
            client_timeouts,
            logging: TcpLogging { on: log?, dontlog_normal: dontlog_normal?, dontlog_null: dontlog_null? },
            log: site_log?,
            tls: tls?,
            acls: acls?,
            tcp_request: tcp_request?,
            tcp_response: tcp_response?,
            accept_proxy: accept_proxy?,
            max_connections: max_connections?,
            max_connections_per_second: per_second?,
            pool,
            routes,
            spoe: spoe?,
        },
        listen_pos,
    ))
}

/// `persist_rdp_cookie: <имя>` or `true` (the name `msts`).
pub(super) fn decode_rdp_name(d: &mut Diags, node: &Node) -> Option<Option<String>> {
    match &node.kind {
        Kind::Scalar { .. } if matches!(text(d, node), Some("true")) => Some(Some("msts".into())),
        Kind::Scalar { .. } => match text(d, node)? {
            t if !t.is_empty() && t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') => Some(Some(t.to_string())),
            t => {
                d.err(node.pos, format!("persist_rdp_cookie: имя \"{t}\" не годится"), None);
                None
            }
        },
        _ => {
            d.err(node.pos, "persist_rdp_cookie: ожидалось имя cookie или true", None);
            None
        }
    }
}

/// Для TCP допустимы не все алгоритмы: нет HTTP-признаков `uri` и `header:<имя>`.
pub(super) fn decode_tcp_balance(d: &mut Diags, node: &Node) -> Option<Balance> {
    let t = text(d, node)?;
    let b = report(d, node.pos, value::parse_balance(t))?;
    match b {
        Balance::Uri(_) | Balance::Header(_) | Balance::HeaderDomain(_) | Balance::UrlParam(_) => {
            d.err(
                node.pos,
                format!("балансировка \"{t}\" недопустима для tcp"),
                None,
            );
            None
        }
        // A sample that reads the HTTP request has nothing to read in TCP.
        Balance::Hash(expr) if value::reads_http(&expr) => {
            d.err(node.pos, format!("balance hash {expr}: выражение читает HTTP-запрос (заголовки, путь, cookie), а в tcp его нет"), None);
            None
        }
        other => Some(other),
    }
}


