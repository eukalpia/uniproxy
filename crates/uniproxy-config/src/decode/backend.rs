//! Бэкенды: адреса, веса, TLS к бэкенду.

use crate::error::{Diags, Pos, first_at};
use crate::model::*;
use crate::syntax::{Entry, Kind, Node};
use crate::value::{self, ValueError};

use super::cookie::{server_cookie, server_cookie_of};
use super::health::Named;
use super::proxy_v2::decode_introduction;
use super::server_check::decode_server_check;
use super::server_ids;
use super::server_socket::decode_server_socket;
use super::track::track_of;
use super::tls::{check_versions, decode_curves, decode_suites};
use super::util::{bool_value, fields, get, null_error, parse_count, path_text, plain_typed, report, required, text, typed};

const BACKEND_KEYS: &[&str] = &["addr", "weight", "backup", "max_connections", "tls", "http2", "slowstart", "cookie", "name", "minconn", "replicas", "resolve", "send_proxy", "proxy_v2", "disabled", "track", "maxqueue", "check", "on_marked_down", "on_marked_up", "max_reuse", "pool_max_conn", "pool_purge_delay", "websocket", "socket", "strict_max_connections", "idle_ping", "pool_name", "id", "guid", "non_stick", "redirect"];

/// Places for the servers of an SRV name, unless `replicas` says otherwise.
const SRV_SERVERS: u16 = 10;

const BACKEND_TLS_KEYS: &[&str] = &[
    "verify",
    "ca",
    "sni",
    "verify_host",
    "crl",
    "cert",
    "key",
    "min_version",
    "max_version",
    "cipher_suites",
    "curves",
    "sigalgs",
    "client_sigalgs",
    "session_reuse",
    "early_data",
];

/// `backend_tls: { verify, ca, sni, verify_host, crl, cert, key, min_version, max_version,
/// cipher_suites, curves }`. What it does not name is as in `base`.
pub(super) fn decode_backend_tls(d: &mut Diags, node: &Node, base: BackendTls) -> Option<BackendTls> {
    let entries = fields(d, node, BACKEND_TLS_KEYS)?;
    let mut t = base;
    let mut ok = true;
    if let Some(e) = get(entries, "verify") {
        match bool_value(d, &e.value) {
            Some(true) => t.verify = true,
            Some(false) => t = BackendTls { verify: false, ca: None, crl: None, verify_host: None, ..t },
            None => ok = false,
        }
    }
    if ["cert", "key"].iter().any(|key| get(entries, key).is_some()) {
        (t.cert, t.key) = (None, None);
    }
    if let Some(e) = get(entries, "ca") {
        match path_text(d, &e.value) {
            Some(p) => t.ca = Some(p),
            None => ok = false,
        }
    }
    if let Some(e) = get(entries, "sni") {
        match text(d, &e.value) {
            Some(n) if n.contains("%[") => t.sni = Some(Sni::Format(n.to_owned())),
            Some(n) if !n.is_empty() && n.len() <= 253 && n.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')) => {
                t.sni = Some(Sni::Name(n.to_ascii_lowercase()));
            }
            Some(n) => {
                d.err(e.value.pos, format!("неверное имя SNI \"{n}\""), Some("имя (api.internal) или формат (%[req.hdr(host),host_only])".into()));
                ok = false;
            }
            None => ok = false,
        }
    }
    if let Some(e) = get(entries, "verify_host") {
        match text(d, &e.value) {
            Some(n) => match uniproxy_tls::ServerName::try_from(n.to_ascii_lowercase()) {
                Ok(_) => t.verify_host = Some(n.to_ascii_lowercase()),
                Err(_) => {
                    d.err(e.value.pos, format!("неверное имя verify_host \"{n}\""), Some("имя DNS или IP, как в сертификате сервера".into()));
                    ok = false;
                }
            },
            None => ok = false,
        }
    }
    for (key, slot) in [("crl", &mut t.crl), ("cert", &mut t.cert), ("key", &mut t.key)] {
        if let Some(e) = get(entries, key) {
            match path_text(d, &e.value) {
                Some(p) => *slot = Some(p),
                None => ok = false,
            }
        }
    }
    if let Some(e) = get(entries, "min_version") {
        match typed(d, &e.value, value::parse_tls_version) {
            Some(v) => t.min_version = v,
            None => ok = false,
        }
    }
    if let Some(e) = get(entries, "max_version") {
        match typed(d, &e.value, value::parse_tls_version) {
            Some(v) => t.max_version = v,
            None => ok = false,
        }
    }
    if let Some(e) = get(entries, "cipher_suites") {
        match decode_suites(d, &e.value) {
            Some(list) => t.cipher_suites = list,
            None => ok = false,
        }
    }
    if let Some(e) = get(entries, "curves") {
        match decode_curves(d, &e.value) {
            Some(list) => t.curves = list,
            None => ok = false,
        }
    }
    if let Some(e) = get(entries, "sigalgs") {
        match super::tls::decode_sigalgs(d, &e.value, "sigalgs") {
            Some(list) => t.sigalgs = list,
            None => ok = false,
        }
    }
    if let Some(e) = get(entries, "client_sigalgs") {
        match super::tls::decode_sigalgs(d, &e.value, "client_sigalgs") {
            Some(list) => t.client_sigalgs = list,
            None => ok = false,
        }
    }
    if let Some(e) = get(entries, "session_reuse") {
        match bool_value(d, &e.value) {
            Some(v) => t.session_reuse = v,
            None => ok = false,
        }
    }
    if let Some(e) = get(entries, "early_data") {
        match bool_value(d, &e.value) {
            Some(v) => t.early_data = v,
            None => ok = false,
        }
    }
    if t.early_data && (!t.session_reuse || t.max_version < uniproxy_tls::TlsVersion::Tls13) {
        d.err(node.pos, "early_data: ранние данные есть только в возобновлённой сессии TLS 1.3", Some("уберите session_reuse: false и max_version: \"1.2\" или early_data".into()));
        ok = false;
    }
    if !t.verify && t.ca.is_some() {
        d.err(node.pos, "ca не имеет смысла при verify: false", None);
        ok = false;
    }
    if !t.verify && (t.verify_host.is_some() || t.crl.is_some()) {
        d.err(node.pos, "verify_host и crl не имеют смысла при verify: false", Some("уберите verify: false или эти ключи".into()));
        ok = false;
    }
    if t.cert.is_some() != t.key.is_some() {
        d.err(node.pos, "cert и key задаются только вместе", Some("клиентский сертификат нужен с его ключом".into()));
        ok = false;
    }
    if check_versions(d, node.pos, t.min_version, t.max_version, &t.cipher_suites).is_none() {
        ok = false;
    }
    ok.then_some(t)
}

/// Что сервер берёт от своего маршрута или листенера там, где сам молчит.
pub(super) struct Around<'a> {
    pub send_proxy: ProxyProtocol,
    pub tls: BackendTls,
    pub socket: ServerSocket,
    pub named: &'a [Named],
}

/// `to`: список, один адрес или один блок.
pub(super) fn decode_backends(d: &mut Diags, node: &Node, around: &Around<'_>) -> Option<Vec<Backend>> {
    let items: Vec<&Node> = match &node.kind {
        Kind::Seq(items) => {
            if items.is_empty() {
                d.err(node.pos, "список to пуст", None);
                return None;
            }
            items.iter().collect()
        }
        Kind::Scalar { .. } | Kind::Map(_) => vec![node],
        Kind::Null => {
            null_error(d, node);
            return None;
        }
        Kind::Invalid => return None,
    };
    let mut out: Vec<(Backend, Pos)> = Vec::new();
    for item in items {
        let Some((backend, raw)) = decode_backend(d, item, around) else {
            continue;
        };
        if let Some((_, first)) = out.iter().find(|(b, _)| b.addr == backend.addr) {
            d.err(
                item.pos,
                format!("адрес \"{raw}\" уже есть в списке to"),
                Some(first_at(*first)),
            );
            continue;
        }
        out.push((backend, item.pos));
    }
    let mut out: Vec<Backend> = out.into_iter().map(|(b, _)| b).collect();
    super::server_resolve::part(&mut out);
    Some(out)
}

/// Один бэкенд. Возвращает сам бэкенд и исходный текст адреса для сообщений.
/// `tls: false` beside `https://`, or `http2: false` beside `h2://`: one of the two is a mistake, and nobody
/// but the operator knows which.
fn agrees(d: &mut Diags, key: &Entry, value: bool, scheme: bool) -> Option<bool> {
    if scheme && !value {
        d.err(key.value.pos, format!("{}: false противоречит схеме адреса", key.key), Some("уберите ключ или схему".into()));
        return None;
    }
    Some(value || scheme)
}

fn decode_backend(d: &mut Diags, node: &Node, around: &Around<'_>) -> Option<(Backend, String)> {
    match &node.kind {
        Kind::Scalar { text, .. } => {
            let Scheme { tls, http2, app, rest } = Scheme::of(text);
            let (addr, srv) = backend_addr(d, node, &rest)?;
            let replicas = if srv { Replicas::Records(SRV_SERVERS) } else { Replicas::One };
            if !leads_to(d, &around.socket, &addr, node.pos) {
                return None;
            }
            Some((
                Backend { tls, http2, app, replicas, send_proxy: around.send_proxy, ..Backend::new(addr) },
                text.clone(),
            ))
        }
        Kind::Map(_) => {
            let entries = fields(d, node, BACKEND_KEYS)?;
            let (mut scheme_tls, mut scheme_http2, mut scheme_app) = (false, false, None);
            let addr_found = required(d, entries, node.pos, "addr").and_then(|n| {
                let t = text(d, n)?;
                let Scheme { tls, http2, app, rest } = Scheme::of(t);
                (scheme_tls, scheme_http2, scheme_app) = (tls, http2, app);
                backend_addr(d, n, &rest).map(|a| (a, t.to_string()))
            });
            let tls = match get(entries, "tls") {
                Some(e) if matches!(e.value.kind, Kind::Map(_)) => decode_backend_tls(d, &e.value, around.tls.clone()).map(|own| (true, Some(Box::new(own)))),
                Some(e) => bool_value(d, &e.value).and_then(|v| agrees(d, e, v, scheme_tls)).map(|v| (v, None)),
                None => Some((scheme_tls, None)),
            };
            let http2 = match get(entries, "http2") {
                Some(e) => bool_value(d, &e.value).and_then(|v| agrees(d, e, v, scheme_http2)),
                None => Some(scheme_http2),
            };
            let websocket_h1 = match get(entries, "websocket") {
                Some(e) => websocket_h1(d, &e.value),
                None => Some(false),
            };
            let own_socket = match get(entries, "socket") {
                Some(e) => decode_server_socket(d, &e.value, around.socket.clone()).map(|own| Some(Box::new(own))),
                None => Some(None),
            };
            let slowstart = match get(entries, "slowstart") {
                Some(e) => typed(d, &e.value, value::parse_duration).map(Some),
                None => Some(None),
            };
            let (addr, addr_text) = match addr_found {
                Some((a, raw)) => (Some(a), raw),
                None => (None, String::new()),
            };
            let weight = match get(entries, "weight") {
                Some(e) => plain_typed(d, &e.value, "ожидалось целое число", value::parse_weight),
                None => Some(1),
            };
            let backup = match get(entries, "backup") {
                Some(e) => bool_value(d, &e.value),
                None => Some(false),
            };
            let max_connections = match get(entries, "max_connections") {
                Some(e) => typed(d, &e.value, value::parse_max_connections).map(Some),
                None => Some(None),
            };
            let cookie = match get(entries, "cookie") {
                Some(e) => server_cookie_of(d, &e.value),
                None => Some(ServerCookie::Derived),
            };
            let minconn = match get(entries, "minconn") {
                Some(e) => typed(d, &e.value, value::parse_max_connections).map(Some),
                None => Some(None),
            };
            let name_of = match get(entries, "name") {
                Some(e) => server_cookie(d, &e.value).map(Some),
                None => Some(None),
            };
            let disabled = match get(entries, "disabled") {
                Some(e) => bool_value(d, &e.value),
                None => Some(false),
            };
            let check = match get(entries, "check") {
                Some(e) => decode_server_check(d, &e.value, around.named, http2 == Some(true)).map(Some),
                None => Some(None),
            };
            let track = match get(entries, "track") {
                Some(e) => track_of(d, &e.value).map(Some),
                None => Some(None),
            };
            let maxqueue = match get(entries, "maxqueue") {
                Some(e) => plain_typed(d, &e.value, "ожидалось целое число", parse_maxqueue),
                None => Some(0),
            };
            let max_reuse = match get(entries, "max_reuse") {
                Some(e) => plain_typed(d, &e.value, "ожидалось -1 или целое число от 0", parse_max_reuse),
                None => Some(None),
            };
            let pool_max_conn = match get(entries, "pool_max_conn") {
                Some(e) => super::proxy::decode_pool_max_conn(d, &e.value).map(Some),
                None => Some(None),
            };
            let pool_purge_delay = match get(entries, "pool_purge_delay") {
                Some(e) => typed(d, &e.value, value::parse_duration).map(Some),
                None => Some(None),
            };
            let non_stick = match get(entries, "non_stick") {
                Some(e) => bool_value(d, &e.value),
                None => Some(false),
            };
            let redirect = match get(entries, "redirect") {
                Some(e) => match text(d, &e.value) {
                    Some(place) if super::route::is_http_url(place) => Some(Some(place.to_owned())),
                    Some(_) => {
                        d.err(e.value.pos, "redirect: нужен полный адрес с http:// или https://", Some("с относительным адресом клиент ходил бы по кругу".into()));
                        None
                    }
                    None => None,
                },
                None => Some(None),
            };
            let strict = match get(entries, "strict_max_connections") {
                Some(e) => bool_value(d, &e.value),
                None => Some(false),
            };
            let idle_ping = match get(entries, "idle_ping") {
                Some(e) => typed(d, &e.value, value::parse_duration).map(Some),
                None => Some(None),
            };
            let pool_name = match get(entries, "pool_name") {
                Some(e) => text(d, &e.value).filter(|t| !t.is_empty()).map(|t| Some(t.to_owned())).or_else(|| {
                    d.err(e.value.pos, "pool_name: ожидался формат, например \"%[req.hdr(x-user)]\"", None);
                    None
                }),
                None => Some(None),
            };
            let id = match get(entries, "id") {
                Some(e) => server_ids::id_of(d, &e.value).map(Some),
                None => Some(None),
            };
            let guid = match get(entries, "guid") {
                Some(e) => server_ids::guid_of(d, &e.value).map(Some),
                None => Some(None),
            };
            let shutdown_when_down = only_action(d, entries, "on_marked_down", "shutdown-sessions");
            let shutdown_backups_when_up = only_action(d, entries, "on_marked_up", "shutdown-backup-sessions");
            let introduction = decode_introduction(d, entries, around.send_proxy);
            let count = match get(entries, "replicas") {
                Some(e) => plain_typed(d, &e.value, "ожидалось целое число", parse_replicas).map(Some),
                None => Some(None),
            };
            let (addr, srv) = addr?;
            let (tls, own_tls) = tls?;
            let (send_proxy, proxy_v2) = introduction?;
            if strict? && max_connections?.is_none() {
                d.err(node.pos, "strict_max_connections без max_connections ничего не ограничивает", Some("добавьте max_connections".into()));
                return None;
            }
            if idle_ping?.is_some() && !http2? {
                d.err(node.pos, "idle_ping работает только по HTTP/2", Some("добавьте http2: true или уберите idle_ping".into()));
                return None;
            }
            let replicas = match (count?, srv) {
                (n, true) => Replicas::Records(n.unwrap_or(SRV_SERVERS)),
                (None, false) => Replicas::One,
                (Some(n), false) => Replicas::Addresses(n),
            };
            if replicas != Replicas::One && !check_replicas(d, entries, &addr, node.pos) {
                return None;
            }
            let resolve = match get(entries, "resolve") {
                Some(e) => Some(super::server_resolve::decode_server_resolve(d, &e.value, &addr, replicas)?),
                None => None,
            };
            let own_socket = own_socket?;
            if !leads_to(d, own_socket.as_deref().unwrap_or(&around.socket), &addr, node.pos) {
                return None;
            }
            Some((
                Backend {
                    addr,
                    weight: weight?,
                    backup: backup?,
                    max_connections: max_connections?,
                    tls,
                    own_tls,
                    own_socket,
                    http2: http2?,
                    app: scheme_app,
                    websocket_h1: websocket_h1?,
                    slowstart: slowstart?,
                    cookie: cookie?,
                    name: name_of?,
                    minconn: minconn?,
                    replicas,
                    resolve,
                    send_proxy,
                    proxy_v2,
                    disabled: disabled?,
                    track: track?,
                    check: check?,
                    maxqueue: maxqueue?,
                    shutdown_when_down: shutdown_when_down?,
                    shutdown_backups_when_up: shutdown_backups_when_up?,
                    max_reuse: max_reuse?,
                    pool_max_conn: pool_max_conn?,
                    pool_purge_delay: pool_purge_delay?,
                    non_stick: non_stick?,
                    redirect: redirect?,
                    strict_max_connections: strict?,
                    idle_ping: idle_ping?,
                    pool_name: pool_name?,
                    id: id?.map_or(0, |(n, _)| n),
                    id_at: id?.map(|(_, at)| at),
                    guid: guid?,
                },
                addr_text,
            ))
        }
        Kind::Seq(_) => {
            d.err(
                node.pos,
                "ожидался адрес или блок вида ключ: значение",
                None,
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

/// Whether a server at `addr` can be reached as `socket` says.
fn leads_to(d: &mut Diags, socket: &ServerSocket, addr: &Address, pos: Pos) -> bool {
    let ipv6 = matches!(addr, Address::Ip(a) if a.ip().to_canonical().is_ipv6());
    if socket.socks4.is_some() && ipv6 {
        d.err(pos, format!("через SOCKS4 нельзя подключиться к {addr}: он знает только адреса IPv4"), Some("для этого сервера: socket: { socks4: off }".into()));
    }
    socket.socks4.is_none() || !ipv6
}

/// What the scheme of a backend address says.
struct Scheme {
    tls: bool,
    http2: bool,
    app: Option<AppScheme>,
    /// The address, with the scheme's port where it names none.
    rest: String,
}

impl Scheme {
    /// `https://` and `h2://` are TLS, port 443 by default; `http://` and `h2c://` are in the
    /// clear, port 80. `uwsgi://` and `scgi://`, or `uwsgi+unix:/path`, name an application, which has no
    /// port by default. Anything else is an address as it is.
    fn of(t: &str) -> Scheme {
        for app in [AppScheme::Uwsgi, AppScheme::Scgi] {
            let Some(rest) = t.strip_prefix(app.name()) else { continue };
            let host = rest.strip_prefix("://").map(|rest| rest.strip_suffix('/').unwrap_or(rest));
            if let Some(rest) = host.or_else(|| rest.strip_prefix('+').filter(|rest| rest.starts_with("unix:"))) {
                return Scheme { tls: false, http2: false, app: Some(app), rest: rest.to_string() };
            }
        }
        const SCHEMES: [(&str, bool, bool); 4] =
            [("https://", true, false), ("http://", false, false), ("h2://", true, true), ("h2c://", false, true)];
        let known = SCHEMES.iter().find_map(|&(s, tls, http2)| t.strip_prefix(s).map(|rest| (tls, http2, rest)));
        let Some((tls, http2, rest)) = known else {
            return Scheme { tls: false, http2: false, app: None, rest: t.to_string() };
        };
        let rest = rest.strip_suffix('/').unwrap_or(rest);
        let has_port = if rest.starts_with('[') { rest.contains("]:") } else { rest.contains(':') };
        let port = if tls { 443 } else { 80 };
        Scheme { tls, http2, app: None, rest: if has_port { rest.to_string() } else { format!("{rest}:{port}") } }
    }
}

/// Whether `key` is there: it names what to do, and there is one `action` only.
fn only_action(d: &mut Diags, entries: &[Entry], key: &str, action: &str) -> Option<bool> {
    let Some(e) = get(entries, key) else { return Some(false) };
    if text(d, &e.value)? == action {
        return Some(true);
    }
    d.err(e.value.pos, format!("{key}: допустимо только {action}"), None);
    None
}

/// `websocket: auto | h1`: whether it is `h1`.
fn websocket_h1(d: &mut Diags, node: &Node) -> Option<bool> {
    match text(d, node)? {
        "auto" => Some(false),
        "h1" => Some(true),
        other => {
            let hint = "по HTTP/2 WebSocket идёт сам, если сервер сообщает, что умеет (RFC 8441)";
            d.err(node.pos, format!("websocket: ожидалось auto или h1, а не \"{other}\""), Some(hint.into()));
            None
        }
    }
}

/// `max_reuse`: -1 is no limit, otherwise the number of requests after the first one.
pub(super) fn parse_max_reuse(s: &str) -> Result<Option<u32>, ValueError> {
    match s.parse::<i64>() {
        Ok(-1) => Ok(None),
        Ok(n) if (0..=i64::from(u32::MAX)).contains(&n) => Ok(Some(n as u32)),
        _ => Err(ValueError { message: format!("max_reuse: ожидалось -1 или целое число от 0, а не \"{s}\""), hint: None }),
    }
}

/// `maxqueue`: 0 is no limit.
fn parse_maxqueue(s: &str) -> Result<u32, ValueError> {
    let n = s.parse().ok().filter(|n| *n <= 10_000_000);
    n.ok_or_else(|| ValueError { message: format!("maxqueue от 0 до 10000000: \"{s}\""), hint: None })
}

/// `replicas`: from 1 to 1000.
fn parse_replicas(s: &str) -> Result<u16, ValueError> {
    match parse_count(s)? {
        n @ 1..=1000 => Ok(n as u16),
        n => Err(ValueError { message: format!("replicas {n} вне диапазона 1..1000"), hint: None }),
    }
}

/// What cannot be said of several servers at once.
fn check_replicas(d: &mut Diags, entries: &[Entry], addr: &Address, pos: Pos) -> bool {
    if !matches!(addr, Address::Name { .. }) {
        d.err(pos, "replicas имеет смысл только с именем: у IP-адреса один сервер", None);
        return false;
    }
    // (`cookie: off` names none, and is for all of them.)
    let names = |key: &str, e: &Entry| key != "cookie" || !matches!(&e.value.kind, Kind::Scalar { text, quoted: false } if text == "off");
    for key in ["name", "cookie", "id", "guid"] {
        if let Some(e) = get(entries, key).filter(|e| names(key, e)) {
            d.err(e.value.pos, format!("{key} называет один сервер, а здесь их может быть несколько"), None);
            return false;
        }
    }
    true
}

/// An address, and whether it is an SRV name: `_http._tcp.app.consul`, without a port.
fn backend_addr(d: &mut Diags, node: &Node, t: &str) -> Option<(Address, bool)> {
    let name = t.rsplit_once(':').map_or(t, |(name, _)| name);
    if name.starts_with('_') && name.contains("._") {
        if !value::is_server_name(name) {
            d.err(node.pos, format!("неверное имя SRV \"{name}\""), Some("например _http._tcp.app.consul".into()));
            return None;
        }
        return Some((Address::Name { host: name.to_ascii_lowercase(), port: 0 }, true));
    }
    let addr = report(d, node.pos, value::parse_address(t))?;
    if let Address::Any { .. } = addr {
        d.err(node.pos, "для бэкенда нужен хост: host:port", None);
        return None;
    }
    Some((addr, false))
}
