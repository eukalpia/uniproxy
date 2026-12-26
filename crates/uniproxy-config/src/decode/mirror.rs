//! The block `mirror` of a route, or of a site in the short form.

use std::time::Duration;

use crate::error::{Diags, Pos};
use crate::model::*;
use crate::syntax::{Entry, Node};
use crate::value::{self, ValueError};

use super::health::Named;
use super::mail::AlertsPatch;
use super::proxy::decode_proxy;
use super::util::{bool_value, fields, get, text, typed, valid_ident};

const KEYS: &[&str] = &["to", "route", "sample", "body", "max_body", "timeout", "max_copies"];

/// The largest `max_body`: every copy that is being made holds as much.
const MOST_BODY: u64 = 64 << 20;

/// A mirror, and its servers if they stand in it.
pub(super) struct Decoded {
    pub mirror: Mirror,
    servers: Option<Proxy>,
    at: Pos,
}

/// `{ to | route, sample, body, max_body, timeout, max_copies }`.
pub(super) fn decode_mirror(d: &mut Diags, node: &Node, named: &[Named]) -> Option<Decoded> {
    let entries = fields(d, node, KEYS)?;
    let (servers, route, at) = match (get(entries, "to"), get(entries, "route")) {
        (Some(to), None) => match decode_proxy(d, &[], to, named, &AlertsPatch::default(), None) {
            Some(Action::Proxy(p)) => (Some(p), Some(String::new()), to.key_pos),
            _ => (None, None, to.key_pos),
        },
        (None, Some(e)) => (None, name_of(d, &e.value), e.value.pos),
        (Some(_), Some(e)) => {
            d.err(e.key_pos, "mirror: to и route нельзя использовать вместе", None);
            (None, None, e.key_pos)
        }
        (None, None) => {
            d.err(node.pos, "mirror: нужен to или route", Some("например { to: 10.0.0.9:8080 } или { route: staging }".into()));
            (None, None, node.pos)
        }
    };
    let sample = match get(entries, "sample") {
        None => Some(1_000_000),
        Some(e) => typed(d, &e.value, parse_share),
    };
    let body = match get(entries, "body") {
        None => Some(true),
        Some(e) => bool_value(d, &e.value),
    };
    let max_body = match get(entries, "max_body") {
        None => Some(ByteSize(64 << 10)),
        Some(e) => typed(d, &e.value, value::parse_size).and_then(|size| {
            if size.0 > MOST_BODY {
                d.err(e.value.pos, "mirror: max_body не больше 64m", Some("столько памяти может занять каждая копия".into()));
                return None;
            }
            Some(size)
        }),
    };
    let timeout = match get(entries, "timeout") {
        None => Some(Duration::from_secs(5)),
        Some(e) => typed(d, &e.value, value::parse_duration),
    };
    let max_copies = match get(entries, "max_copies") {
        None => Some(1000),
        Some(e) => typed(d, &e.value, |s| value::parse_count_in(s, "max_copies", 1, 100_000)),
    };
    let route = RuleText { text: route?, file: d.file().to_string(), line: at.line, col: at.col };
    Some(Decoded { mirror: Mirror { route, sample: sample?, body: body?, max_body: max_body?, timeout: timeout?, max_copies: max_copies? }, servers, at })
}

fn name_of(d: &mut Diags, node: &Node) -> Option<String> {
    let name = text(d, node)?;
    if !valid_ident(name) {
        d.err(node.pos, format!("неверное имя маршрута \"{name}\""), None);
        return None;
    }
    Some(name.to_owned())
}

/// `10%` or `0.5%`, in millionths.
fn parse_share(s: &str) -> Result<u32, ValueError> {
    let percent = s.strip_suffix('%').filter(|n| n.bytes().all(|b| b.is_ascii_digit() || b == b'.')).and_then(|n| n.parse::<f64>().ok());
    match percent.map(|p| (p * 1e4).round()) {
        Some(share @ 1.0..=1e6) => Ok(share as u32),
        _ => Err(ValueError { message: format!("sample: \"{s}\""), hint: Some("доля больше 0% и до 100%, например 10% или 0.5%".into()) }),
    }
}

/// `mirror` among the keys of the route `index` of the site `host`. Servers that stand in it get a route of
/// their own, which nothing else leads to: it comes back.
pub(super) fn attach(d: &mut Diags, entries: &[Entry], named: &[Named], route: &mut Route, (host, index): (&str, usize)) -> Option<Option<Route>> {
    let Some(e) = get(entries, "mirror") else { return Some(None) };
    let Decoded { mut mirror, servers, at } = decode_mirror(d, &e.value, named)?;
    let hidden = servers.map(|servers| {
        let of = match (&route.name, index) {
            (Some(own), _) => own.name.clone(),
            (None, 0) => host.to_owned(),
            (None, n) => format!("{host}_{}", n + 1),
        };
        mirror.route.text = format!("{of}.mirror");
        let name = RouteName { name: mirror.route.text.clone(), line: at.line, col: at.col };
        Route { name: Some(name), by_name: ByName::Only, for_copies: true, ..Route::of(Action::Proxy(servers)) }
    });
    route.mirror = Some(mirror);
    Some(hidden)
}
