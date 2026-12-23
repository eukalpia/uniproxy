//! Блок `listen`, слушатели и проверка конфликтов портов.

use crate::error::{Diags, Pos, first_at};
use crate::model::*;
use crate::syntax::{Entry, Kind, Node};
use crate::value;

use super::listen_opts::{ListenSockets, Role, decode_listener};
use super::tls::decode_admin_tls;
use super::util::{fields, get, typed};

const LISTEN_KEYS: &[&str] = &["http", "https", "admin"];

fn is_wildcard(addr: &Address) -> bool {
    match addr {
        Address::Any { .. } => true,
        Address::Ip(sa) => sa.ip().is_unspecified(),
        _ => false,
    }
}

fn port_of(addr: &Address) -> Option<u16> {
    match addr {
        Address::Any { port } | Address::Name { port, .. } => Some(*port),
        Address::Ip(sa) => Some(sa.port()),
        Address::Unix(_) => None,
    }
}

/// Два listener-а конфликтуют, если порты совпадают, а адреса пересекаются:
/// один из них — подстановочный или адреса равны.
fn listeners_conflict(a: &Address, b: &Address) -> bool {
    match (port_of(a), port_of(b)) {
        (Some(pa), Some(pb)) if pa == pb => is_wildcard(a) || is_wildcard(b) || a == b,
        _ => false,
    }
}

/// Слушатель для проверки конфликтов портов.
#[derive(Clone)]
pub(super) struct Listener {
    pub(super) addr: Address,
    /// `None` значит значение по умолчанию.
    pub(super) pos: Option<Pos>,
    /// Для значений по умолчанию: имя ключа, например `listen.http`.
    pub(super) default_label: Option<&'static str>,
}

impl Listener {
    fn origin(&self) -> String {
        match (self.pos, self.default_label) {
            (Some(p), _) => first_at(p),
            (None, Some(label)) => format!("первое объявление: {label}, значение по умолчанию (выключить: {label}: off)"),
            (None, None) => String::new(),
        }
    }
}

/// Слушатель сайтов.
pub(super) enum Web {
    On(Listener),
    /// `off`: порт не открывается.
    Off,
    /// Не разобрался, ошибка уже записана.
    Bad,
}

impl Web {
    pub(super) fn listener(&self) -> Option<&Listener> {
        match self {
            Web::On(l) => Some(l),
            Web::Off | Web::Bad => None,
        }
    }

    pub(super) fn is_off(&self) -> bool {
        matches!(self, Web::Off)
    }
}

/// Блок `listen`. `admin` — `None`, если эндпоинт выключен (так по умолчанию) или не разобрался.
pub(super) struct ListenBlock {
    pub(super) http: Web,
    pub(super) https: Web,
    pub(super) admin: Option<Listener>,
    pub(super) admin_tls: Option<AdminTls>,
    pub(super) sockets: ListenSockets,
}

impl Default for ListenBlock {
    fn default() -> Self {
        ListenBlock { http: Web::On(default_http()), https: Web::On(default_https()), admin: None, admin_tls: None, sockets: ListenSockets::default() }
    }
}

fn default_http() -> Listener {
    Listener {
        addr: Address::Any { port: 80 },
        pos: None,
        default_label: Some("listen.http"),
    }
}

fn default_https() -> Listener {
    Listener {
        addr: Address::Any { port: 443 },
        pos: None,
        default_label: Some("listen.https"),
    }
}

pub(super) fn check_listener_conflicts(listeners: &[(Listener, Pos)], d: &mut Diags) {
    for i in 0..listeners.len() {
        for j in 0..i {
            let (earlier, _) = &listeners[j];
            let (later, fallback) = &listeners[i];
            if listeners_conflict(&earlier.addr, &later.addr) {
                let port = port_of(&later.addr).unwrap_or(0);
                let pos = later.pos.unwrap_or(*fallback);
                d.err(
                    pos,
                    format!("порт {port} уже занят"),
                    Some(earlier.origin()),
                );
                break;
            }
        }
    }
}

pub(super) fn decode_listen(d: &mut Diags, node: &Node) -> ListenBlock {
    let Some(entries) = fields(d, node, LISTEN_KEYS) else {
        return ListenBlock { http: Web::Bad, https: Web::Bad, ..ListenBlock::default() };
    };
    let mut block = ListenBlock::default();
    if let Some(e) = get(entries, "admin") {
        block.admin_tls = decode_admin_tls(d, &e.value).flatten();
    }
    let mut one = |key: &str, role: Role, opts: &mut ListenOptions| -> Option<Web> {
        let node = &get(entries, key)?.value;
        if matches!(&node.kind, Kind::Scalar { text, .. } if text == "off") {
            return Some(Web::Off);
        }
        let Some((addr, o)) = decode_listener(d, node, role) else { return Some(Web::Bad) };
        *opts = o;
        Some(Web::On(Listener { addr, pos: Some(node.pos), default_label: None }))
    };
    if let Some(Web::On(l)) = one("admin", Role::Admin, &mut block.sockets.admin) {
        block.admin = Some(l);
    }
    if let Some(w) = one("http", Role::Web, &mut block.sockets.http) {
        block.http = w;
    }
    if let Some(w) = one("https", Role::Web, &mut block.sockets.https) {
        block.https = w;
    }
    block
}

/// Согласует `tls` сайтов с выключенными слушателями. При `https: off` сайт без своего `tls`
/// работает по HTTP; всё, что просит недоступный порт явно, — ошибка.
pub(super) fn match_sites(d: &mut Diags, listen: &ListenBlock, sites_entry: Option<&Entry>, sites: &mut [Site]) {
    let (http_off, https_off) = (listen.http.is_off(), listen.https.is_off());
    if https_off {
        for s in sites.iter_mut().filter(|s| s.tls == TlsMode::Auto) {
            s.tls = TlsMode::Off;
        }
    }
    let Some(Entry { value: Node { kind: Kind::Map(entries), .. }, .. }) = sites_entry else { return };
    for site in entries {
        let Kind::Map(keys) = &site.value.kind else { continue };
        let tls = get(keys, "tls").map(|e| &e.value);
        let pos = tls.map_or(site.value.pos, |n| n.pos);
        let off = matches!(tls, Some(Node { kind: Kind::Scalar { text, .. }, .. }) if text == "off");
        let files = matches!(tls, Some(Node { kind: Kind::Map(_), .. }));
        let problem = match (http_off, https_off) {
            (true, true) => "сайт недоступен: listen.http и listen.https выключены",
            (_, true) if tls.is_some() && !off => "сайту нужен HTTPS, а listen.https выключен",
            (true, _) if off => "сайт работает только по HTTP (tls: off), а listen.http выключен",
            (true, _) if !files => "автоматический сертификат выдаётся через HTTP, а listen.http выключен: задайте tls: {cert, key}",
            _ => continue,
        };
        d.err(pos, problem, None);
    }
}

pub(super) fn decode_listen_addr(d: &mut Diags, node: &Node) -> Option<Address> {
    let addr = typed(d, node, value::parse_address)?;
    if let Address::Name { .. } = addr {
        d.err(node.pos, "адрес listen должен быть :порт или IP:порт", None);
        return None;
    }
    Some(addr)
}
