//! Блок `listen`, слушатели и проверка конфликтов портов.

use crate::error::{Diags, Pos, first_at};
use crate::model::*;
use crate::syntax::{Entry, Node};
use crate::value;

use super::listen_opts::{ListenSockets, Role, decode_listener};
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
            (None, Some(label)) => format!("первое объявление: {label}, значение по умолчанию"),
            (None, None) => String::new(),
        }
    }
}

pub(super) fn default_http() -> Listener {
    Listener {
        addr: Address::Any { port: 80 },
        pos: None,
        default_label: Some("listen.http"),
    }
}

pub(super) fn default_https() -> Listener {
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

/// Адреса `listen.http`, `listen.https` и `listen.admin`. Каждый может не разобраться
/// (`None`); `admin` ещё и `None`, если не задан (эндпоинт выключен).
pub(super) fn decode_listen(
    d: &mut Diags,
    node: &Node,
) -> (Option<Listener>, Option<Listener>, Option<Listener>, ListenSockets) {
    let Some(entries) = fields(d, node, LISTEN_KEYS) else {
        return (None, None, None, ListenSockets::default());
    };
    let mut sockets = ListenSockets::default();
    let mut one = |d: &mut Diags, e: &Entry, role: Role| -> Option<Listener> {
        let (addr, opts) = decode_listener(d, &e.value, role)?;
        match (role, e.key.as_str()) {
            (Role::Web, "https") => sockets.https = opts,
            (Role::Web, _) => sockets.http = opts,
            _ => sockets.admin = opts,
        }
        Some(Listener { addr, pos: Some(e.value.pos), default_label: None })
    };
    let admin = get(entries, "admin").and_then(|e| one(d, e, Role::Admin));
    let http = match get(entries, "http") {
        Some(e) => one(d, e, Role::Web),
        None => Some(default_http()),
    };
    let https = match get(entries, "https") {
        Some(e) => one(d, e, Role::Web),
        None => Some(default_https()),
    };
    (http, https, admin, sockets)
}

pub(super) fn decode_listen_addr(d: &mut Diags, node: &Node) -> Option<Address> {
    let addr = typed(d, node, value::parse_address)?;
    if let Address::Name { .. } = addr {
        d.err(node.pos, "адрес listen должен быть :порт или IP:порт", None);
        return None;
    }
    Some(addr)
}
