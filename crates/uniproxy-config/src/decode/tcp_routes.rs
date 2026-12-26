//! Маршруты TCP-листенера (`routes:`): условие `if` и свой пул; всё, чего маршрут не задал, берётся
//! из пула листенера.

use std::collections::HashSet;

use crate::error::{Diags, Pos};
use crate::model::*;
use crate::syntax::{Kind, Node};

use super::health::Named;
use super::tcp_pool::{POOL_KEYS, decode_pool, decode_send_proxy};
use super::timeouts::decode_route_timeouts;
use super::util::{bool_value, fields, get, null_error, text};

const ROUTE_KEYS: &[&str] = &["name", "if", "unless", "timeouts", "id", "guid", "use_route", "by_name"];

/// Все ключи маршрута: свои и ключи пула. Ключ листенера (`listen`, `tls`, `acls`...) здесь не
/// знаком и даёт ошибку, как и любой неизвестный ключ.
fn route_keys() -> Vec<&'static str> {
    ROUTE_KEYS.iter().chain(POOL_KEYS).copied().collect()
}

/// `routes:` листенера. `default` — его пул: маршрут без своего значения берёт его.
pub(super) fn decode_routes(d: &mut Diags, node: &Node, named: &[Named], default: &TcpPool, default_send_proxy: ProxyProtocol) -> Option<Vec<TcpRoute>> {
    let items = match &node.kind {
        Kind::Seq(items) => items,
        Kind::Invalid => return None,
        Kind::Null => {
            null_error(d, node);
            return None;
        }
        Kind::Scalar { .. } | Kind::Map(_) => {
            d.err(node.pos, "routes: ожидался список маршрутов", Some("каждый маршрут — блок с name, if и to".into()));
            return None;
        }
    };
    let keys = route_keys();
    let mut out = Vec::new();
    let mut names: HashSet<String> = HashSet::new();
    let mut ok = true;
    for (place, item) in items.iter().enumerate() {
        // A route without `name` is named by its place in the list: `1`, `2`, ... Another route
        // with that name is the usual error of two equal names.
        let Some(route) = decode_route(d, item, &keys, named, default, default_send_proxy, place + 1) else {
            ok = false;
            continue;
        };
        if let Some(name) = &route.name
            && !names.insert(name.clone())
        {
            d.err(item.pos, format!("имя маршрута \"{name}\" уже есть в этом листенере"), Some("имена маршрутов уникальны".into()));
            ok = false;
        }
        out.push(route);
    }
    ok.then_some(out)
}

fn decode_route(d: &mut Diags, node: &Node, keys: &[&str], named: &[Named], default: &TcpPool, default_send_proxy: ProxyProtocol, place: usize) -> Option<TcpRoute> {
    let entries = fields(d, node, keys)?;
    let name = match get(entries, "name") {
        Some(e) => decode_name(d, &e.value).map(Some),
        None => Some(Some(place.to_string())),
    };
    let cond = match (get(entries, "if"), get(entries, "unless")) {
        (Some(_), Some(_)) => {
            d.err(node.pos, "маршрут задаёт одно условие: if или unless, не оба", None);
            None
        }
        (Some(e), None) => decode_cond(d, &e.value, "if").map(Some),
        (None, Some(e)) => decode_cond(d, &e.value, "unless").map(Some),
        (None, None) => Some(None),
    };
    let ident = super::server_ids::ident_of(d, entries);
    let by_name = match get(entries, "by_name") {
        Some(e) if text(d, &e.value) == Some("only") => Some(ByName::Only),
        Some(e) => bool_value(d, &e.value).map(|yes| if yes { ByName::Yes } else { ByName::No }),
        None => Some(ByName::No),
    };
    let use_route = match get(entries, "use_route") {
        Some(e) => decode_use(d, &e.value).map(Some),
        None => Some(None),
    };
    let to = get(entries, "to").map(|e| &e.value);
    if use_route.as_ref().is_some_and(|u| u.is_some()) {
        // The pool is the named route's: a route that names one has no servers of its own.
        if let Some(e) = POOL_KEYS.iter().chain(&["timeouts"]).find_map(|k| get(entries, k)) {
            d.err(e.value.pos, "у маршрута use_route пула нет: он берёт пул названного маршрута", Some("уберите ключи пула или use_route".into()));
            return None;
        }
    } else if to.is_none() && get(entries, "return").is_none() && get(entries, "pass").is_none() {
        d.err(node.pos, "маршрут без to и без use_route", Some("to — серверы маршрута, use_route — имя маршрута, чей пул он берёт".into()));
        return None;
    }
    if by_name.is_some_and(|b| b != ByName::No) && get(entries, "name").is_none() {
        d.err(node.pos, "by_name без name: маршрут нечем назвать", None);
        return None;
    }
    let send_proxy = decode_send_proxy(d, entries, default_send_proxy);
    let timeouts = match get(entries, "timeouts") {
        Some(e) => decode_route_timeouts(d, &e.value, &default.timeouts),
        None => Some(default.timeouts.clone()),
    };
    let pool = decode_pool(d, node.pos, entries, named, to, Some(default), (send_proxy?, timeouts?));
    Some(TcpRoute { name: name?, ident: ident?, cond: cond?, use_route: use_route?, by_name: by_name?, pool: pool? })
}

/// `use_route: <имя>` or a format with `%[`: the name of the route whose pool this one takes.
fn decode_use(d: &mut Diags, node: &Node) -> Option<RuleText> {
    let t = text(d, node)?.trim();
    if t.is_empty() {
        d.err(node.pos, "use_route: имя пустое", None);
        return None;
    }
    Some(RuleText { text: t.to_string(), file: d.file().to_string(), line: node.pos.line, col: node.pos.col })
}

/// The names that `use_route` names must be routes of this listener, and not routes that take
/// another pool themselves. A format names routes only when a client comes: it is not checked.
pub(super) fn check_uses(d: &mut Diags, routes: &[TcpRoute]) -> bool {
    let mut ok = true;
    for r in routes {
        let Some(u) = &r.use_route else { continue };
        if u.text.contains('%') {
            continue;
        }
        match routes.iter().find(|t| t.name.as_deref() == Some(u.text.as_str())) {
            Some(t) if t.use_route.is_some() => {
                d.err(Pos { line: u.line, col: u.col }, format!("use_route: маршрут \"{}\" сам берёт другой маршрут", u.text), Some("назовите маршрут, у которого есть to".into()));
                ok = false;
            }
            Some(_) => {}
            None => {
                d.err(Pos { line: u.line, col: u.col }, format!("use_route: нет маршрута с именем \"{}\"", u.text), Some("имя маршрута — его ключ name".into()));
                ok = false;
            }
        }
    }
    ok
}

fn decode_name(d: &mut Diags, node: &Node) -> Option<String> {
    let t = text(d, node)?;
    if t.is_empty() || t.chars().any(char::is_whitespace) {
        d.err(node.pos, format!("имя маршрута \"{t}\" не годится: пустое или с пробелами"), None);
        return None;
    }
    Some(t.to_string())
}

/// `if: "{ req.ssl_sni -i mail.example.com }"` or `unless: ...`: the condition is kept as `if <expr>`
/// or `unless <expr>`, as the other conditions of the configuration are.
fn decode_cond(d: &mut Diags, node: &Node, keyword: &str) -> Option<RuleText> {
    let t = text(d, node)?.trim();
    if t.is_empty() {
        d.err(node.pos, format!("{keyword}: условие пустое"), None);
        return None;
    }
    Some(RuleText { text: format!("{keyword} {t}"), file: d.file().to_string(), line: node.pos.line, col: node.pos.col })
}
