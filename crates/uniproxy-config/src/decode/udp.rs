//! Блок `udp`: листенеры датаграмм. Серверы, балансировка, проверки и журнал у них те же, что у `tcp`.

use crate::error::{Diags, Pos};
use crate::model::*;
use crate::syntax::{Entry, Kind, Node};
use crate::value;

use super::health::{Named, names_a_kind};
use super::listen::{Listener, check_listener_conflicts};
use super::listen_opts::{Role, decode_listener};
use super::log::decode_site_log;
use super::rules::{decode_acls, decode_rule_list};
use super::tcp_pool::{decode_pool, decode_send_proxy};
use super::timeouts::{default_client_timeouts, default_tcp_timeouts};
use super::util::{LIST_MSG, bool_value, fields, get, null_error, required, text, typed, valid_ident};

const KEYS: &[&str] = &[
    "id",
    "guid",
    "name",
    "listen",
    "to",
    "balance",
    "hash",
    "health",
    "timeout",
    "responses",
    "max_sessions",
    "max_sessions_per_client",
    "send_proxy",
    "server_socket",
    "server_state",
    "allbackups",
    "alerts",
    "acls",
    "tcp_request",
    "log",
    "dontlog_normal",
    "dontlog_null",
];

/// Параметры `listen`, которые есть и у сокета датаграмм; остальные — о соединениях.
const SOCKET_KEYS: &[&str] = &["address", "interface", "v4v6", "v6only", "transparent", "id", "name", "label", "guid_prefix"];

const MAX_RESPONSES: u32 = 1_000_000;

/// Листенеры, каждый с местом адреса в файле.
pub(super) fn decode_udp_list(d: &mut Diags, node: &Node, named: &[Named]) -> Vec<(UdpListener, Pos)> {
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
        d.err(node.pos, "список udp пуст", None);
    }
    let mut found: Vec<(UdpListener, Pos)> = Vec::new();
    for item in items {
        let Some((listener, pos)) = decode_one(d, item, named) else { continue };
        if let Some(name) = &listener.name
            && found.iter().any(|(l, _)| l.name.as_ref() == Some(name))
        {
            d.err(pos, format!("udp-листенер с именем \"{name}\" уже есть"), Some("имена разные: по ним листенеры различают в статистике".into()));
        }
        found.push((listener, pos));
    }
    found
}

/// Один порт UDP — один хозяин: `udp`, `log_forwards` и HTTP/3 (`others`).
pub(super) fn check_ports(d: &mut Diags, others: Vec<(Listener, Pos)>, udp: &[(UdpListener, Pos)]) {
    let ours = udp.iter().map(|(l, pos)| (Listener { addr: l.base.listen.clone(), pos: Some(*pos), default_label: None }, *pos));
    check_listener_conflicts(&others.into_iter().chain(ours).collect::<Vec<_>>(), d);
}

fn decode_one(d: &mut Diags, node: &Node, named: &[Named]) -> Option<(UdpListener, Pos)> {
    let entries = fields(d, node, KEYS)?;
    let listen = required(d, entries, node.pos, "listen").and_then(|n| decode_listen(d, n).map(|(addr, opts)| (addr, opts, n.pos)));
    let to = required(d, entries, node.pos, "to");
    let ident = super::server_ids::ident_of(d, entries);
    let name = decode_name(d, entries);
    let mut own = |key: &str, what: fn(&str) -> Result<u32, value::ValueError>| match get(entries, key) {
        Some(e) => typed(d, &e.value, what).map(Some),
        None => Some(None),
    };
    let responses = own("responses", |s| value::parse_count_in(s, "responses", 0, MAX_RESPONSES));
    let max_sessions = own("max_sessions", |s| value::parse_count_in(s, "max_sessions", 1, 10_000_000));
    let per_client = own("max_sessions_per_client", |s| value::parse_count_in(s, "max_sessions_per_client", 1, 10_000_000));
    let timeout = match get(entries, "timeout") {
        Some(e) => typed(d, &e.value, value::parse_duration),
        None => Some(UdpListener::DEFAULT_TIMEOUT),
    };
    let acls = match get(entries, "acls") {
        Some(e) => decode_acls(d, &e.value),
        None => Some(Vec::new()),
    };
    let tcp_request = match get(entries, "tcp_request") {
        Some(e) => decode_rule_list(d, &e.value).filter(|rules| check_rules(d, e, rules)),
        None => Some(Vec::new()),
    };
    let mut flag = |key: &str| get(entries, key).map_or(Some(false), |e| bool_value(d, &e.value));
    let (dontlog_normal, dontlog_null) = (flag("dontlog_normal"), flag("dontlog_null"));
    let (log, site_log) = match get(entries, "log") {
        None => (Some(true), Some(None)),
        Some(e) if matches!(&e.value.kind, Kind::Scalar { .. }) && matches!(text(d, &e.value), Some("true" | "false")) => (bool_value(d, &e.value), Some(None)),
        Some(e) => match decode_site_log(d, &e.value) {
            Some(s) => (Some(!s.off), Some(Some(s))),
            None => (None, None),
        },
    };
    if let Some(e) = get(entries, "health") {
        check_health(d, &e.value, named);
    }
    let send_proxy = decode_send_proxy(d, entries, ProxyProtocol::Off);
    let pool = to.and_then(|to| decode_pool(d, node.pos, entries, named, Some(to), Some(&unlike_tcp()), (send_proxy?, default_tcp_timeouts())));
    let pool = pool.filter(|pool| check_pool(d, node.pos, pool));

    let (listen, listen_opts, pos) = listen?;
    let (max_sessions, per_client) = (max_sessions?, per_client?);
    if let (Some(all), Some(one)) = (max_sessions, per_client)
        && one > all
    {
        d.err(node.pos, format!("max_sessions_per_client ({one}) больше max_sessions ({all}): одному клиенту можно не больше, чем всем"), None);
        return None;
    }
    let base = TcpListener {
        name: None,
        ident: ident?,
        listen,
        listen_opts,
        client_timeouts: default_client_timeouts(),
        logging: TcpLogging { on: log?, dontlog_normal: dontlog_normal?, dontlog_null: dontlog_null? },
        log: site_log?,
        tls: None,
        acls: acls?,
        tcp_request: tcp_request?,
        tcp_response: Vec::new(),
        accept_proxy: AcceptProxy::No,
        max_connections: max_sessions.unwrap_or(UdpListener::DEFAULT_SESSIONS),
        max_connections_per_second: None,
        pool: pool?,
        routes: Vec::new(),
        spoe: Vec::new(),
    };
    Some((UdpListener { base, name: name?, timeout: timeout?, responses: responses?, max_sessions, max_sessions_per_client: per_client }, pos))
}

/// Чем пул без своих ключей отличается от TCP: проверка соединением ничего не говорит о порте UDP, поэтому
/// без `health` проверок нет.
fn unlike_tcp() -> TcpPool {
    TcpPool {
        backends: Vec::new(),
        server_state: PoolState::Global,
        balance: Balance::RoundRobin,
        hash: HashConfig::default(),
        health: HealthCheck { enabled: false, ..HealthCheck::tcp() },
        timeouts: default_tcp_timeouts(),
        backend_tls: BackendTls::default(),
        allbackups: false,
        fullconn: None,
        persist_rdp_cookie: None,
        use_server: Vec::new(),
        force_persist: Vec::new(),
        persist: false,
        redispatch: None,
        stick: Vec::new(),
        retries: 0,
        abort_on_close: false,
        server_socket: ServerSocket::default(),
        alerts: None,
        instead: None,
    }
}

/// Обычная проверка — соединение TCP с портом сервера, а за портом UDP его, как правило, нет.
fn check_health(d: &mut Diags, node: &Node, named: &[Named]) {
    let Kind::Map(entries) = &node.kind else { return };
    if !names_a_kind(node, named) && get(entries, "port").is_none() {
        d.err(node.pos, "у udp нет проверки по умолчанию: скажите, какой она будет", Some("dns: имя, udp: {send, contains}, port: порт TCP или type".into()));
    }
}

fn decode_name(d: &mut Diags, entries: &[Entry]) -> Option<Option<String>> {
    let Some(e) = get(entries, "name") else { return Some(None) };
    let name = text(d, &e.value)?;
    if !valid_ident(name) {
        d.err(e.value.pos, format!("неверное имя udp-листенера: \"{name}\""), Some("буквы, цифры, _, - и точка".into()));
        return None;
    }
    Some(Some(name.to_string()))
}

fn decode_listen(d: &mut Diags, node: &Node) -> Option<(Address, ListenOptions)> {
    if let Kind::Map(entries) = &node.kind
        && let Some(e) = entries.iter().find(|e| !SOCKET_KEYS.contains(&e.key.as_str()) && super::listen_opts::OBJECT_KEYS.contains(&e.key.as_str()))
    {
        d.err(e.key_pos, format!("у сокета UDP нет параметра {}", e.key), Some(format!("допустимо: {}", SOCKET_KEYS.join(", "))));
        return None;
    }
    let (addr, opts) = decode_listener(d, node, Role::Tcp)?;
    if let Address::Unix(_) = addr {
        d.err(node.pos, "udp слушает только :порт или IP:порт", None);
        return None;
    }
    Some((addr, opts))
}

/// Соединения и потока байтов нет, поэтому есть только правила о клиенте, который пришёл.
fn check_rules(d: &mut Diags, e: &Entry, rules: &[RuleText]) -> bool {
    let mut good = true;
    for r in rules {
        let mut words = r.text.split_whitespace();
        let (first, action) = (words.next().unwrap_or_default(), words.next().unwrap_or_default());
        let wrong = if first != "connection" {
            format!("у udp есть только правила connection, а не \"{first}\"")
        } else if action == "expect-proxy" {
            "expect-proxy у udp нет: заголовок PROXY от клиента не читается".to_string()
        } else {
            continue;
        };
        let pos = if r.line > 0 { Pos { line: r.line, col: r.col } } else { e.value.pos };
        d.err(pos, wrong, Some("например: connection reject if { src -f bad.lst }".into()));
        good = false;
    }
    good
}

/// Чего с датаграммами не бывает: ошибка, а не ключ без действия.
fn check_pool(d: &mut Diags, pos: Pos, pool: &TcpPool) -> bool {
    let mut wrong = Vec::new();
    if matches!(pool.balance, Balance::RdpCookie(_)) {
        wrong.push("balance rdp-cookie — о соединениях TCP".to_string());
    }
    for (i, b) in pool.backends.iter().enumerate() {
        let n = i + 1;
        let mut not = |is: bool, what: &str| {
            if is {
                wrong.push(format!("сервер {n} в to: {what}"));
            }
        };
        not(matches!(b.addr, Address::Unix(_)), "у unix-сокета нет UDP");
        not(b.tls, "TLS поверх UDP нет: датаграммы идут как есть");
        let kept = b.max_reuse.is_some() || b.pool_max_conn.is_some() || b.pool_purge_delay.is_some();
        not(b.http2 || b.websocket_h1 || b.idle_ping.is_some() || kept, "h2, websocket, idle_ping, max_reuse, pool_max_conn и pool_purge_delay — о HTTP");
        not(b.strict_max_connections || b.minconn.is_some(), "strict_max_connections и minconn — о соединениях TCP, здесь есть max_connections");
        not(b.send_proxy == ProxyProtocol::V1, "send_proxy v1 не знает UDP: только v2");
        let s = b.socket_as(&pool.server_socket);
        let ours = ServerSocket { source: s.source, transparent: s.transparent.clone(), interface: s.interface.clone(), ..ServerSocket::default() };
        not(*s != ours, "из server_socket у UDP есть только source, transparent и interface");
    }
    let good = wrong.is_empty();
    wrong.into_iter().for_each(|w| d.err(pos, w, None));
    good
}
