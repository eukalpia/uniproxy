//! Socket options of listeners. `listen.http`, `listen.https`, `listen.admin` and the `listen`
//! of a tcp listener take an address or, in the object form, an address with options.

use std::time::Duration;

use crate::error::Diags;
use crate::model::*;
use crate::syntax::{Entry, Kind, Node};
use crate::value::{self, ValueError};

use super::listen::decode_listen_addr;
use super::server_ids::{LISTENER_NAME_KEYS, listener_names};
use super::proxy_from::decode_accept_proxy;
use super::util::{bool_value, fields, get, plain_typed, required, string_list, typed};

/// Ключи объектной формы `listen`. Для tcp-листенера не используется `proxy_protocol`.
pub(crate) const OBJECT_KEYS: &[&str] = &[
    "address",
    "backlog",
    "proto",
    "alpn",
    "early_data",
    "defer_accept",
    "tfo",
    "mss",
    "interface",
    "namespace",
    "v4v6",
    "v6only",
    "transparent",
    "save_syn",
    "congestion_control",
    "tcp_md5",
    "tcp_user_timeout",
    "keepalive",
    "nolinger",
    "proxy_protocol",
    "max_connections",
    "max_connections_per_second",
    "idle_ping",
    "socket_stats",
    "mode",
    "user",
    "group",
];
/// Ключи, которые есть только у IP-сокетов, и те, которые есть только у файла unix-сокета.
const IP_KEYS: &[&str] = &[
    "defer_accept",
    "tfo",
    "mss",
    "interface",
    "namespace",
    "v4v6",
    "v6only",
    "transparent",
    "save_syn",
    "congestion_control",
    "tcp_md5",
    "tcp_user_timeout",
    "keepalive",
    "nolinger",
];
const FILE_KEYS: &[&str] = &["mode", "user", "group"];
/// Ключи, которые есть только у `listen.more`: протокол и правила самого адреса (см. `listen_more`).
const MORE_EXTRA_KEYS: &[&str] = &["tls", "acls", "tcp_request"];
/// Ключи, которые есть только у `listen.admin`: TLS эндпоинта.
const ADMIN_EXTRA_KEYS: &[&str] = &["tls", "client_auth", "names"];
/// Ключи, которые говорят о клиентах сайтов.
const WEB_KEYS: &[&str] = &["proto", "proxy_protocol", "max_connections", "max_connections_per_second", "idle_ping", "alpn", "early_data"];
/// Ключи, которые есть только у `listen.command_sockets`.
const COMMAND_EXTRA_KEYS: &[&str] = &["level", "severity_output", "token", "insecure"];
const KEEPALIVE_KEYS: &[&str] = &["idle", "interval", "count"];
const INT_MSG: &str = "ожидалось целое число";
const KEEPALIVE_HINT: &str = "например: keepalive: {idle: 2m, interval: 30s, count: 5} или keepalive: true";

/// Где стоит слушатель: от этого зависят допустимые ключи.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Role {
    /// `listen.http` и `listen.https`: принимают `proxy_protocol`.
    Web,
    /// Один из `listen.more`: то же, и свои правила.
    More,
    /// `listen.admin`: без `proxy_protocol`.
    Admin,
    /// Один из `listen.command_sockets`.
    Commands,
    /// `listen` tcp-листенера: PROXY protocol включается `accept_proxy`.
    Tcp,
}

impl Role {
    /// За слушателем стоят сайты.
    fn is_web(self) -> bool {
        matches!(self, Role::Web | Role::More)
    }
}

/// Параметры сокетов трёх слушателей `listen`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ListenSockets {
    pub http: ListenOptions,
    pub https: ListenOptions,
    pub admin: ListenOptions,
}

/// Адрес слушателя (строка) или объект с `address` и параметрами сокета.
pub(crate) fn decode_listener(d: &mut Diags, node: &Node, role: Role) -> Option<(Address, ListenOptions)> {
    if !matches!(node.kind, Kind::Map(_)) {
        let (addr, also) = decode_addresses(d, node, role)?;
        return Some((addr, ListenOptions { also, ..ListenOptions::default() }));
    }
    let mut keys = OBJECT_KEYS.to_vec();
    keys.extend_from_slice(match role {
        Role::Admin => ADMIN_EXTRA_KEYS,
        Role::Commands => COMMAND_EXTRA_KEYS,
        _ => LISTENER_NAME_KEYS,
    });
    match role {
        Role::More => keys.extend_from_slice(MORE_EXTRA_KEYS),
        // No clients of sites come there.
        Role::Commands => keys.retain(|k| !WEB_KEYS.contains(k)),
        _ => {}
    }
    let entries = fields(d, node, &keys)?;
    let addr = required(d, entries, node.pos, "address").and_then(|n| decode_addresses(d, n, role));
    let opts = decode_listen_options(d, entries, role);
    // These are no binds of a proxy: they take no names.
    let names = if matches!(role, Role::Admin | Role::Commands) { Some(ListenerNames::default()) } else { listener_names(d, entries) };
    let (opts, names) = (opts?, names?);
    let (addr, also) = addr?;
    for addr in std::iter::once(&addr).chain(&also) {
        let foreign = match addr {
            Address::Unix(a) if a.path().is_some() => IP_KEYS.to_vec(),
            Address::Unix(_) => [IP_KEYS, FILE_KEYS].concat(),
            _ => FILE_KEYS.to_vec(),
        };
        if let Some(e) = entries.iter().find(|e| foreign.contains(&e.key.as_str())) {
            d.err(e.key_pos, format!("у сокета {addr} нет параметра {}", e.key), None);
            return None;
        }
    }
    Some((addr, ListenOptions { names, also, ..opts }))
}

/// Больше не бывает нужно, а каждый адрес — это сокет на каждый поток.
const MAX_ADDRESSES: usize = 64;

/// `address`: адрес или, у слушателей сайтов, список адресов.
fn decode_addresses(d: &mut Diags, node: &Node, role: Role) -> Option<(Address, Vec<Address>)> {
    let Kind::Seq(items) = &node.kind else { return Some((decode_listen_addr(d, node)?, Vec::new())) };
    if !role.is_web() {
        d.err(node.pos, "несколько адресов бывает только у слушателей сайтов", Some("здесь нужен один адрес; для ещё одного порта объявите ещё один слушатель".into()));
        return None;
    }
    if items.is_empty() || items.len() > MAX_ADDRESSES {
        d.err(node.pos, format!("в списке адресов должно быть от 1 до {MAX_ADDRESSES}"), None);
        return None;
    }
    let read: Vec<Option<Address>> = items.iter().map(|item| decode_listen_addr(d, item)).collect();
    let mut all = read.into_iter().collect::<Option<Vec<_>>>()?;
    for (i, item) in items.iter().enumerate() {
        if let Some(j) = (0..i).find(|&j| all[j].overlaps(&all[i])) {
            d.err(item.pos, format!("адрес {} уже занят адресом {} этого же списка", all[i], all[j]), None);
            return None;
        }
    }
    let first = all.remove(0);
    Some((first, all))
}

/// Значение ключа, если он есть; иначе `default`.
fn field<T>(
    d: &mut Diags,
    entries: &[Entry],
    key: &str,
    default: T,
    decode: impl FnOnce(&mut Diags, &Node) -> Option<T>,
) -> Option<T> {
    match get(entries, key) {
        Some(e) => decode(d, &e.value),
        None => Some(default),
    }
}

pub(super) fn decode_listen_options(d: &mut Diags, entries: &[Entry], role: Role) -> Option<ListenOptions> {
    if !role.is_web() && let Some(e) = get(entries, "proxy_protocol") {
        let (msg, hint) = match role {
            Role::Tcp => ("в tcp-listener PROXY protocol включается ключом accept_proxy", Some("например: accept_proxy: true".into())),
            _ => ("proxy_protocol поддерживается только для listen.http и listen.https", None),
        };
        d.err(e.key_pos, msg, hint);
        return None;
    }
    let of_web = |e: &&Entry| matches!(e.key.as_str(), "max_connections" | "max_connections_per_second" | "idle_ping" | "alpn" | "early_data");
    if !role.is_web() && let Some(e) = entries.iter().find(of_web) {
        let msg = match role {
            Role::Tcp if e.key == "alpn" => "протоколы tcp-listener-а пишутся в его tls: tls: {alpn: [imap]}".into(),
            Role::Tcp if e.key == "early_data" => {
                "early_data есть только у HTTPS: что придёт в TCP до конца рукопожатия, может оказаться повтором чужой записи, а отличить безвредное там нельзя".into()
            }
            Role::Tcp if e.key != "idle_ping" => format!("{} пишется рядом с listen, а не внутри", e.key),
            _ => format!("{} есть только у listen.http и listen.https", e.key),
        };
        d.err(e.key_pos, msg, None);
        return None;
    }
    let max_connections = field(d, entries, "max_connections", None, |d, n| typed(d, n, value::parse_max_connections).map(Some));
    let per_second = field(d, entries, "max_connections_per_second", None, |d, n| typed(d, n, value::parse_per_second).map(Some));
    let idle_ping = field(d, entries, "idle_ping", None, |d, n| typed(d, n, value::parse_duration).map(Some));
    let backlog = field(d, entries, "backlog", None, |d, n| {
        plain_typed(d, n, INT_MSG, |s| count_in(s, "backlog", 1, 65535)).map(Some)
    });
    let proto = field(d, entries, "proto", None, |d, n| plain_typed(d, n, "proto: h1 или h2", parse_proto).map(Some));
    let alpn = field(d, entries, "alpn", None, |d, n| decode_alpn(d, n, get(entries, "proto").is_some()).map(Some));
    let early_data = field(d, entries, "early_data", false, bool_value);
    let defer_accept = field(d, entries, "defer_accept", false, bool_value);
    let tfo = field(d, entries, "tfo", false, bool_value);
    let mss = field(d, entries, "mss", None, |d, n| {
        plain_typed(d, n, INT_MSG, |s| count_in(s, "mss", 88, 65535)).map(Some)
    });
    let interface = field(d, entries, "interface", None, |d, n| typed(d, n, parse_interface).map(Some));
    let namespace = field(d, entries, "namespace", None, |d, n| typed(d, n, parse_namespace).map(Some));
    let v4v6 = field(d, entries, "v4v6", false, bool_value);
    let v6only = field(d, entries, "v6only", false, bool_value);
    let transparent = field(d, entries, "transparent", false, bool_value);
    let save_syn = field(d, entries, "save_syn", None, |d, n| typed(d, n, parse_save_syn));
    let congestion_control = field(d, entries, "congestion_control", None, |d, n| typed(d, n, value::parse_congestion).map(Some));
    let tcp_md5 = field(d, entries, "tcp_md5", None, |d, n| typed(d, n, value::parse_md5).map(Some));
    let tcp_user_timeout = field(d, entries, "tcp_user_timeout", None, |d, n| {
        typed(d, n, value::parse_duration).map(Some)
    });
    let keepalive = field(d, entries, "keepalive", None, decode_keepalive);
    let nolinger = field(d, entries, "nolinger", false, bool_value);
    let socket_stats = field(d, entries, "socket_stats", false, bool_value);
    let proxy_protocol = field(d, entries, "proxy_protocol", AcceptProxy::No, |d, n| {
        decode_accept_proxy(d, n, |d, n| typed(d, n, parse_accept).map(|()| true))
    });
    let mode = field(d, entries, "mode", None, |d, n| typed(d, n, value::parse_mode).map(Some));
    let user = field(d, entries, "user", None, |d, n| typed(d, n, value::parse_account).map(Some));
    let group = field(d, entries, "group", None, |d, n| typed(d, n, value::parse_account).map(Some));

    let (v4v6, v6only) = (v4v6?, v6only?);
    if v4v6 && v6only {
        if let Some(e) = get(entries, "v6only").or_else(|| get(entries, "v4v6")) {
            d.err(e.key_pos, "v4v6 и v6only взаимно исключают друг друга", None);
        }
        return None;
    }
    Some(ListenOptions {
        names: ListenerNames::default(),
        also: Vec::new(),
        backlog: backlog?,
        defer_accept: defer_accept?,
        tfo: tfo?,
        mss: mss?,
        interface: interface?,
        namespace: namespace?,
        v4v6,
        v6only,
        transparent: transparent?,
        save_syn: save_syn?,
        congestion_control: congestion_control?,
        tcp_md5: tcp_md5?,
        tcp_user_timeout: tcp_user_timeout?,
        keepalive: keepalive?,
        nolinger: nolinger?,
        proxy_protocol: proxy_protocol?,
        max_connections: max_connections?,
        max_connections_per_second: per_second?,
        idle_ping: idle_ping?,
        proto: proto?,
        alpn: alpn?,
        early_data: early_data?,
        socket_stats: socket_stats?,
        mode: mode?,
        user: user?,
        group: group?,
    })
}

/// `save_syn`: с какого заголовка хранить первый пакет.
fn parse_save_syn(s: &str) -> Result<Option<SaveSyn>, ValueError> {
    match s {
        "off" => Ok(None),
        "ip" => Ok(Some(SaveSyn::Ip)),
        "ethernet" => Ok(Some(SaveSyn::Ethernet)),
        _ => Err(ValueError { message: format!("save_syn: бывает ip, ethernet или off, а не \"{s}\""), hint: None }),
    }
}

/// `keepalive: true|false` или блок с `idle`, `interval`, `count`. `false` выключает.
pub(super) fn decode_keepalive(d: &mut Diags, node: &Node) -> Option<Option<TcpKeepAlive>> {
    if !matches!(node.kind, Kind::Map(_)) {
        let on = bool_value(d, node)?;
        if !on {
            return Some(None);
        }
        return Some(Some(TcpKeepAlive::default()));
    }
    let entries = fields(d, node, KEEPALIVE_KEYS)?;
    let idle = field(d, entries, "idle", None, |d, n| typed(d, n, parse_at_least_1s).map(Some));
    let interval = field(d, entries, "interval", None, |d, n| typed(d, n, parse_at_least_1s).map(Some));
    let count = field(d, entries, "count", None, |d, n| {
        plain_typed(d, n, INT_MSG, |s| count_in(s, "count", 1, 100)).map(Some)
    });
    Some(Some(TcpKeepAlive { idle: idle?, interval: interval?, count: count? }))
}

/// `alpn: [http/1.1, h2]` or `off`.
fn decode_alpn(d: &mut Diags, node: &Node, has_proto: bool) -> Option<Vec<String>> {
    if has_proto {
        d.err(node.pos, "alpn вместе с proto: proto уже говорит, какой протокол один", Some("оставьте что-то одно".into()));
        return None;
    }
    if matches!(&node.kind, Kind::Scalar { text, .. } if text == "off") {
        return Some(Vec::new());
    }
    let names = string_list(d, node, "alpn")?;
    if let Some((other, pos)) = names.iter().find(|(name, _)| !matches!(name.as_str(), "h2" | "http/1.1" | "http/1.0")) {
        d.err(*pos, format!("alpn: сайты не говорят на \"{other}\""), Some("есть h2, http/1.1 и http/1.0; без ALPN — alpn: off".into()));
        return None;
    }
    Some(names.into_iter().map(|(name, _)| name).collect())
}

/// A non-negative integer in `min..=max`, without signs, spaces or leading zeros.
fn parse_proto(s: &str) -> Result<HttpProto, ValueError> {
    match s {
        "h1" => Ok(HttpProto::H1),
        "h2" => Ok(HttpProto::H2),
        _ => Err(ValueError { message: format!("proto должен быть h1 или h2: \"{s}\""), hint: None }),
    }
}

fn count_in(s: &str, name: &str, min: u32, max: u32) -> Result<u32, ValueError> {
    let bad = || ValueError {
        message: format!("{name} должен быть целым числом от {min} до {max}: \"{s}\""),
        hint: None,
    };
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0')) {
        return Err(bad());
    }
    match s.parse::<u32>() {
        Ok(n) if (min..=max).contains(&n) => Ok(n),
        _ => Err(bad()),
    }
}

fn parse_at_least_1s(s: &str) -> Result<Duration, ValueError> {
    let v = value::parse_duration(s)?;
    if v < Duration::from_secs(1) {
        return Err(ValueError {
            message: format!("ожидался интервал не меньше 1s: \"{s}\""),
            hint: Some(KEEPALIVE_HINT.into()),
        });
    }
    Ok(v)
}

/// Имя интерфейса: непустое, до 15 символов, без пробелов, управляющих символов и косых черт.
pub(super) fn parse_interface(s: &str) -> Result<String, ValueError> {
    if s.is_empty()
        || s.len() > 15
        || s.contains(char::is_whitespace)
        || s.chars().any(char::is_control)
        || s.contains('/')
    {
        return Err(ValueError {
            message: format!("имя интерфейса должно быть до 15 символов без пробелов: \"{s}\""),
            hint: None,
        });
    }
    Ok(s.to_string())
}

/// Имя сетевого пространства имён, как у `ip netns`: это имя файла.
pub(super) fn parse_namespace(s: &str) -> Result<String, ValueError> {
    if s.is_empty() || s.len() > 255 || matches!(s, "." | "..") || s.contains(['/', '\0']) || s.contains(char::is_whitespace) {
        return Err(ValueError { message: format!("namespace: имя, как его показывает ip netns list, а не \"{s}\""), hint: None });
    }
    Ok(s.to_string())
}

fn parse_accept(s: &str) -> Result<(), ValueError> {
    if s == "accept" {
        Ok(())
    } else {
        Err(ValueError {
            message: format!("proxy_protocol: ожидалось accept, получено \"{s}\""),
            hint: Some("единственное значение: accept".into()),
        })
    }
}
