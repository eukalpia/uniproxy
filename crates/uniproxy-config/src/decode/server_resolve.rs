//! `resolve` сервера: что он сам хочет от адресов своего имени.

use crate::error::Diags;
use crate::model::*;
use crate::syntax::Node;

use super::dns::decode_family;
use super::global::decode_networks;
use super::util::{bool_value, fields, get, text};

const KEYS: &[&str] = &["prefer", "networks", "ignore_weight", "distinct"];

/// `resolve: { prefer, networks, ignore_weight, distinct }` of the server at `addr`.
pub(super) fn decode_server_resolve(d: &mut Diags, node: &Node, addr: &Address, replicas: Replicas) -> Option<Box<ServerResolve>> {
    let entries = fields(d, node, KEYS)?;
    if !matches!(addr, Address::Name { .. }) {
        d.err(node.pos, "resolve: у сервера нет имени, искать нечего", Some("уберите resolve или задайте сервер именем".into()));
        return None;
    }
    let prefer = match get(entries, "prefer") {
        Some(e) => decode_family(d, &e.value).map(Some),
        None => Some(None),
    };
    let networks = match get(entries, "networks") {
        Some(e) => decode_networks(d, &e.value).map(Some),
        None => Some(None),
    };
    let ignore_weight = match get(entries, "ignore_weight") {
        Some(e) => match bool_value(d, &e.value) {
            Some(true) if !matches!(replicas, Replicas::Records(_)) => {
                d.err(e.value.pos, "ignore_weight: веса бывают только у записей SRV", Some("адрес вида _http._tcp.имя".into()));
                None
            }
            said => said,
        },
        None => Some(false),
    };
    let distinct = match get(entries, "distinct") {
        Some(e) => match text(d, &e.value) {
            Some("true") => Some(Distinct::Always),
            Some("false") => Some(Distinct::No),
            Some("prefer") => Some(Distinct::Prefer),
            Some(other) => {
                d.err(e.value.pos, format!("distinct: ожидалось true, prefer или false, а не \"{other}\""), None);
                None
            }
            None => None,
        }
        .filter(|said| {
            let odd = *said != Distinct::No && replicas != Replicas::One;
            if odd {
                d.err(e.value.pos, "distinct вместе с replicas: у серверов одной записи адреса и так разные", None);
            }
            !odd
        }),
        None => Some(Distinct::No),
    };
    Some(Box::new(ServerResolve { prefer: prefer?, networks: networks?, ignore_weight: ignore_weight?, distinct: distinct?, apart: Vec::new() }))
}

/// Brings those of `list` together that have the same name and are to have different addresses. (Who
/// prefers other addresses of it is asked for by a lookup of its own.)
pub(super) fn part(list: &mut [Backend]) {
    let of = |b: &Backend| match (&b.addr, b.resolve.as_deref()) {
        (Address::Name { host, port }, Some(r)) if r.distinct != Distinct::No => {
            Some(((host.clone(), r.prefer, r.networks.clone()), (*port, r.distinct == Distinct::Prefer)))
        }
        _ => None,
    };
    let all: Vec<_> = list.iter().map(of).collect();
    for (b, mine) in list.iter_mut().zip(&all) {
        if let (Some((mine, _)), Some(r)) = (mine, b.resolve.as_deref_mut()) {
            r.apart = all.iter().flatten().filter(|(theirs, _)| theirs == mine).map(|(_, server)| *server).collect();
        }
    }
}
