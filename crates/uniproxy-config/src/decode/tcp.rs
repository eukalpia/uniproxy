//! Блок `tcp`: TCP-листенеры и их балансировка.

use crate::error::{Diags, Pos};
use crate::model::*;
use crate::syntax::{Kind, Node};
use crate::value;

use super::backend::{Around, decode_backend_tls, decode_backends};
use super::bandwidth::limits_first;
use super::health::{Named, decode_health, default_tcp_health};
use super::server_check::check_server_checks;
use super::server_socket;
use super::listen_opts::{Role, decode_listener};
use super::log::decode_site_log;
use super::proxy_from::decode_accept_proxy;
use super::mail::{AlertsPatch, complete, decode_alerts};
use super::rules::{decode_acls, decode_rule_list};
use super::timeouts::{decode_tcp_timeouts, default_tcp_timeouts};
use super::tls::decode_tcp_tls;
use super::util::{LIST_MSG, bool_value, fields, get, null_error, plain_typed, report, required, text, typed};

const TCP_KEYS: &[&str] = &[
    "id",
    "guid",
    "listen",
    "alerts",
    "to",
    "balance",
    "health",
    "timeouts",
    "tls",
    "backend_tls",
    "server_socket",
    "acls",
    "tcp_request",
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
    let to_node = required(d, entries, node.pos, "to");

    let listen = listen_node.and_then(|n| decode_listener(d, n, Role::Tcp).map(|(a, o)| (a, o, n.pos)));
    let ident = super::server_ids::ident_of(d, entries);
    let send_proxy = match get(entries, "send_proxy") {
        Some(e) => typed(d, &e.value, value::parse_proxy_protocol),
        None => Some(ProxyProtocol::Off),
    };
    let backend_tls = match get(entries, "backend_tls") {
        Some(e) => decode_backend_tls(d, &e.value, BackendTls::default()),
        None => Some(BackendTls::default()),
    };
    let server_socket = server_socket::of_route(d, entries);
    let around = Around {
        send_proxy: send_proxy.unwrap_or(ProxyProtocol::Off),
        tls: backend_tls.clone().unwrap_or_default(),
        socket: server_socket.clone().unwrap_or_default(),
        named,
    };
    let backends = to_node.zip(send_proxy).and_then(|(n, _)| decode_backends(d, n, &around)).and_then(|list| {
        // What the TCP listeners do not do is an error, not a key without effect. `maxqueue` is for
        // clients that belong to a server, and nothing ties them to one here.
        if list.iter().any(|b| b.track.is_some() || b.maxqueue > 0 || b.cookie.is_some() || b.minconn.is_some() || b.pool_name.is_some()) {
            d.err(node.pos, "track, maxqueue, cookie, minconn и pool_name у сервера tcp не поддерживаются: только HTTP-маршруты", None);
            return None;
        }
        Some(list)
    });

    let balance = match get(entries, "balance") {
        Some(e) => decode_tcp_balance(d, &e.value),
        None => Some(Balance::RoundRobin),
    };
    let health = match get(entries, "health") {
        Some(e) => decode_health(d, &e.value, true, named),
        None => Some(default_tcp_health()),
    };
    let timeouts = match get(entries, "timeouts") {
        Some(e) => decode_tcp_timeouts(d, &e.value),
        None => Some(default_tcp_timeouts()),
    };
    let tls = match get(entries, "tls") {
        Some(e) => decode_tcp_tls(d, &e.value, tls).map(Some),
        None => Some(None),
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
    let accept_proxy = match get(entries, "accept_proxy") {
        Some(e) => decode_accept_proxy(d, &e.value, bool_value),
        None => Some(AcceptProxy::No),
    };
    let max_connections = match get(entries, "max_connections") {
        Some(e) => plain_typed(
            d,
            &e.value,
            "ожидалось целое число",
            value::parse_max_connections,
        ),
        None => Some(100_000),
    };
    let per_second = match get(entries, "max_connections_per_second") {
        Some(e) => typed(d, &e.value, value::parse_per_second).map(Some),
        None => Some(None),
    };
    let retries = match get(entries, "retries") {
        Some(e) => plain_typed(d, &e.value, "ожидалось целое число", value::parse_retries),
        None => Some(3),
    };

    let mut flag = |key: &str, default: bool| get(entries, key).map_or(Some(default), |e| bool_value(d, &e.value));
    let abort_on_close = flag("abort_on_close", false);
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

    let (addr, listen_opts, listen_pos) = listen?;
    let (backends, health) = (backends?, health?);
    let alerts = match get(entries, "alerts") {
        Some(e) => decode_alerts(d, &e.value).and_then(|own| complete(d, &own, &AlertsPatch::default())),
        None => Some(None),
    };
    if !check_server_checks(d, &backends, &health, node.pos) {
        return None;
    }
    if backends.iter().any(|b| b.check.as_ref().is_some_and(|c| c.observe == Some(Some(ObserveMode::Layer7)))) {
        d.err(node.pos, "observe: layer7 смотрит на ответы HTTP, а у TCP-listener их нет: здесь только layer4", None);
        return None;
    }
    Some((
        TcpListener {
            alerts: alerts?,
            ident: ident?,
            listen: addr,
            listen_opts,
            server_socket: server_socket?,
            logging: TcpLogging { on: log?, dontlog_normal: dontlog_normal?, dontlog_null: dontlog_null? },
            log: site_log?,
            backends,
            balance: balance?,
            health,
            timeouts: timeouts?,
            tls: tls?,
            backend_tls: backend_tls?,
            acls: acls?,
            tcp_request: tcp_request?,
            accept_proxy: accept_proxy?,
            max_connections: max_connections?,
            max_connections_per_second: per_second?,
            retries: retries?,
            abort_on_close: abort_on_close?,
        },
        listen_pos,
    ))
}

/// Для TCP допустимы не все алгоритмы: нет HTTP-признаков `uri` и `header:<имя>`.
fn decode_tcp_balance(d: &mut Diags, node: &Node) -> Option<Balance> {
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
        other => Some(other),
    }
}
