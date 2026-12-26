//! Номера (`id`) и глобальные имена (`guid`) прокси, серверов и слушателей: разбор, автоматические
//! номера и повторы во всей конфигурации. Глобальное имя одно на все объекты, как в HAProxy.

use std::collections::{HashMap, HashSet};

use crate::error::{Diags, Pos};
use crate::model::{Backend, Guid, Ident, ListenerNames, MoreListen, Proxy, Site, TcpListener};
use crate::syntax::{Entry, Node};

use super::listen_opts::ListenSockets;
use super::util::{get, plain_typed, text};

/// Longest `guid`, as HAProxy's `GUID_MAX_LEN`.
const GUID_MAX_LEN: usize = 127;
const GUID_HINT: &str = "допустимы буквы, цифры, '.', ':', '_' и '-', до 127 символов";

/// `id: <число>`: from 1 to 4294967295, as HAProxy's `srv_parse_id`.
pub(super) fn parse_server_id(s: &str) -> Result<u32, crate::value::ValueError> {
    match s.parse::<u64>() {
        Ok(n @ 1..=4_294_967_295) => Ok(n as u32),
        _ => Err(crate::value::ValueError { message: format!("id: ожидалось число от 1 до 4294967295, а не \"{s}\""), hint: None }),
    }
}

/// The syntax of a `guid` (guid.c): 1 to 127 characters, letters, digits, `.`, `:`, `_`, `-`.
fn guid_error(v: &str) -> Option<String> {
    if v.is_empty() || v.len() > GUID_MAX_LEN {
        return Some(format!("guid: длина от 1 до {GUID_MAX_LEN} символов, а не {}", v.len()));
    }
    v.chars()
        .find(|c| !(c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '_' | '-')))
        .map(|c| format!("guid: недопустимый символ '{c}'"))
}

/// `guid: <значение>` сервера, прокси или слушателя.
pub(super) fn guid_of(d: &mut Diags, node: &Node) -> Option<Guid> {
    let v = text(d, node)?;
    if let Some(msg) = guid_error(v) {
        d.err(node.pos, msg, Some(GUID_HINT.into()));
        return None;
    }
    Some(Guid { value: v.to_string(), line: node.pos.line, col: node.pos.col })
}

/// The `id:` of a server or a proxy, with the place where it is written.
pub(super) fn id_of(d: &mut Diags, node: &Node) -> Option<(u32, (usize, usize))> {
    let n = plain_typed(d, node, "ожидалось целое число", parse_server_id)?;
    Some((n, (node.pos.line, node.pos.col)))
}

/// `id` and `guid` of a proxy, from the keys of its block.
pub(super) fn ident_of(d: &mut Diags, entries: &[Entry]) -> Option<Ident> {
    let id = match get(entries, "id") {
        Some(e) => id_of(d, &e.value).map(Some),
        None => Some(None),
    };
    let guid = match get(entries, "guid") {
        Some(e) => guid_of(d, &e.value).map(Some),
        None => Some(None),
    };
    let (id, guid) = (id?, guid?);
    Some(Ident { id: id.map_or(0, |(n, _)| n), id_at: id.map(|(_, at)| at), guid })
}

/// `id`, `name`, `label` and `guid_prefix` of a listener (HAProxy `bind`).
pub(super) fn listener_names(d: &mut Diags, entries: &[Entry]) -> Option<ListenerNames> {
    let id = match get(entries, "id") {
        Some(e) => id_of(d, &e.value).map(Some),
        None => Some(None),
    };
    let name = match get(entries, "name") {
        Some(e) => non_empty(d, &e.value, "name").map(Some),
        None => Some(None),
    };
    let label = match get(entries, "label") {
        Some(e) => non_empty(d, &e.value, "label").map(Some),
        None => Some(None),
    };
    let guid_prefix = match get(entries, "guid_prefix") {
        Some(e) => guid_prefix_of(d, &e.value).map(Some),
        None => Some(None),
    };
    let (id, name, label, guid_prefix) = (id?, name?, label?, guid_prefix?);
    Some(ListenerNames { id: id.map_or(0, |(n, _)| n), id_at: id.map(|(_, at)| at), name, label, guid_prefix, guid: None })
}

fn non_empty(d: &mut Diags, node: &Node, key: &str) -> Option<String> {
    let v = text(d, node)?;
    if v.is_empty() {
        d.err(node.pos, format!("{key}: ожидалась непустая строка"), None);
        return None;
    }
    Some(v.to_string())
}

/// `guid_prefix`: the listener's guid is this and `-0`, so both must follow the rule of a guid.
fn guid_prefix_of(d: &mut Diags, node: &Node) -> Option<Guid> {
    let v = text(d, node)?;
    if let Some(msg) = guid_error(&format!("{v}-0")) {
        d.err(node.pos, format!("guid_prefix: {}", msg.trim_start_matches("guid: ")), Some(GUID_HINT.into()));
        return None;
    }
    Some(Guid { value: v.to_string(), line: node.pos.line, col: node.pos.col })
}

/// Places of the keys that a listener block takes for names.
pub(super) const LISTENER_NAME_KEYS: &[&str] = &["id", "name", "label", "guid_prefix"];

/// Checks the numbers and names of the configuration: proxy and listener numbers (automatic ones
/// in order, skipping the written ones), the numbers of servers in each route, and the `guid` of
/// every object, which is unique among all of them.
/// `web` says which of `listen.http` and `listen.https` are on: an off one takes no number. `more`:
/// `listen.more`.
pub(super) fn check_names(d: &mut Diags, sites: &mut [Site], tcp: &mut [(TcpListener, Pos)], listen: &mut ListenSockets, web: [bool; 2], more: &mut [(MoreListen, Pos)]) {
    let mut routes: Vec<&mut Proxy> = sites
        .iter_mut()
        .flat_map(|s| s.routes.iter_mut())
        .filter_map(|r| r.action.proxy_mut())
        .collect();
    let mut tcps: Vec<&mut TcpListener> = tcp.iter_mut().map(|(t, _)| t).collect();

    // A proxy's number is global: a written one first, then the automatic ones from 2 (as HAProxy).
    {
        let mut idents: Vec<&mut Ident> = routes.iter_mut().map(|p| &mut p.ident).collect();
        for t in tcps.iter_mut() {
            idents.push(&mut t.ident);
            idents.extend(t.routes.iter_mut().map(|r| &mut r.ident));
        }
        assign_numbers(d, idents, 2, "прокси");
    }
    // A listener's number is per proxy: a tcp proxy has one listener, and so has each of `listen.more`;
    // http and https are one frontend.
    for names in tcps.iter_mut().map(|t| &mut t.listen_opts.names).chain(more.iter_mut().map(|(l, _)| &mut l.opts.names)) {
        assign_numbers_in_group(d, &mut [names], 1, "слушатель");
    }
    {
        let mut group: Vec<&mut ListenerNames> = Vec::new();
        if web[0] {
            group.push(&mut listen.http.names);
        }
        if web[1] {
            group.push(&mut listen.https.names);
        }
        assign_numbers_in_group(d, &mut group, 1, "слушатель");
    }
    // Servers: numbers per route.
    {
        let backends: Vec<&mut Vec<Backend>> = routes.iter_mut().map(|p| &mut p.backends).chain(tcps.iter_mut().flat_map(|t| t.pools_mut()).map(|p| &mut p.backends)).collect();
        check_server_numbers(d, backends.into_iter());
    }
    // `guid-prefix` makes the guid of the listener: `<prefix>-0`, as HAProxy's bind_generate_guid.
    let of_more = more.iter_mut().map(|(l, _)| &mut l.opts.names);
    for names in tcps.iter_mut().map(|t| &mut t.listen_opts.names).chain([&mut listen.http.names, &mut listen.https.names]).chain(of_more) {
        if let Some(p) = names.guid_prefix.clone() {
            names.guid = Some(Guid { value: format!("{}-0", p.value), line: p.line, col: p.col });
        }
    }
    // One namespace for every guid: a repeat is an error at the later object.
    let mut seen: HashMap<String, (usize, usize)> = HashMap::new();
    for p in &routes {
        check_guid(d, &mut seen, p.ident.guid.as_ref());
        for b in &p.backends {
            check_guid(d, &mut seen, b.guid.as_ref());
        }
    }
    for t in &tcps {
        check_guid(d, &mut seen, t.ident.guid.as_ref());
        check_guid(d, &mut seen, t.listen_opts.names.guid.as_ref());
        for r in &t.routes {
            check_guid(d, &mut seen, r.ident.guid.as_ref());
        }
        for p in t.pools() {
            for b in &p.backends {
                check_guid(d, &mut seen, b.guid.as_ref());
            }
        }
    }
    for names in [&listen.http.names, &listen.https.names].into_iter().chain(more.iter().map(|(l, _)| &l.opts.names)) {
        check_guid(d, &mut seen, names.guid.as_ref());
    }
}

/// Written numbers are unique among `idents`, and the others get the next free number from `from`.
fn assign_numbers(d: &mut Diags, mut idents: Vec<&mut Ident>, from: u32, what: &str) {
    let mut written: HashMap<u32, (usize, usize)> = HashMap::new();
    for i in idents.iter() {
        let Some(at) = i.id_at else { continue };
        if let Some(&(line, col)) = written.get(&i.id) {
            d.err(
                Pos { line: at.0, col: at.1 },
                format!("id {} уже занят: {what} на строке {line}, столбец {col}", i.id),
                Some("дайте объектам разные id или уберите id".into()),
            );
        } else {
            written.insert(i.id, at);
        }
    }
    let mut next = u64::from(from);
    for i in idents.iter_mut() {
        if i.id_at.is_some() {
            continue;
        }
        while u32::try_from(next).is_ok_and(|n| written.contains_key(&n)) {
            next += 1;
        }
        i.id = u32::try_from(next).unwrap_or(u32::MAX);
        next += 1;
    }
}

/// Listeners of one proxy: written numbers unique, the others in order from `from`.
fn assign_numbers_in_group(d: &mut Diags, group: &mut [&mut ListenerNames], from: u32, what: &str) {
    let mut written: HashMap<u32, (usize, usize)> = HashMap::new();
    for n in group.iter() {
        let Some(at) = n.id_at else { continue };
        if let Some(&(line, col)) = written.get(&n.id) {
            d.err(
                Pos { line: at.0, col: at.1 },
                format!("id {} уже занят: {what} на строке {line}, столбец {col}", n.id),
                Some("дайте слушателям разные id или уберите id".into()),
            );
        } else {
            written.insert(n.id, at);
        }
    }
    let mut next = u64::from(from);
    for n in group.iter_mut() {
        if n.id_at.is_some() {
            continue;
        }
        while u32::try_from(next).is_ok_and(|x| written.contains_key(&x)) {
            next += 1;
        }
        n.id = u32::try_from(next).unwrap_or(u32::MAX);
        next += 1;
    }
}

/// Written server numbers are unique in their route; the others are the next free ones, in order.
fn check_server_numbers<'a>(d: &mut Diags, routes: impl Iterator<Item = &'a mut Vec<Backend>>) {
    for backends in routes {
        let mut written: HashMap<u32, (usize, usize)> = HashMap::new();
        for b in backends.iter() {
            let Some(at) = b.id_at else { continue };
            if let Some(&(line, col)) = written.get(&b.id) {
                d.err(
                    Pos { line: at.0, col: at.1 },
                    format!("id {} уже занят в этом маршруте (строка {line}, столбец {col})", b.id),
                    Some("дайте серверам разные id или уберите id".into()),
                );
            } else {
                written.insert(b.id, at);
            }
        }
        // Written numbers are known before any automatic one is given.
        let taken: HashSet<u32> = written.keys().copied().collect();
        let mut next: u64 = 1;
        for b in backends.iter_mut() {
            if b.id_at.is_some() {
                continue;
            }
            while u32::try_from(next).is_ok_and(|n| taken.contains(&n)) {
                next += 1;
            }
            // Past u32::MAX only with more servers in one route than a configuration can hold.
            b.id = u32::try_from(next).unwrap_or(u32::MAX);
            next += 1;
        }
    }
}

fn check_guid(d: &mut Diags, seen: &mut HashMap<String, (usize, usize)>, g: Option<&Guid>) {
    let Some(g) = g else { return };
    if let Some(&(line, col)) = seen.get(&g.value) {
        d.err(
            Pos { line: g.line, col: g.col },
            format!("guid \"{}\" уже занят другим объектом конфигурации (строка {line}, столбец {col})", g.value),
            None,
        );
    } else {
        seen.insert(g.value.clone(), (g.line, g.col));
    }
}
