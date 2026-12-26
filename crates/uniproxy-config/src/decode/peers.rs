//! Секции `peers`: члены и локальный член. Ссылки стик-таблиц на них проверяются здесь же.

use crate::error::{Diags, Pos};
use crate::model::*;
use crate::syntax::Node;

use crate::value;
use super::listen::Listener;
use super::util::{block, bool_value, fields, get, parse_count, path_text, plain_typed, required, text, typed, valid_ident};
use std::net::IpAddr;

const PEERS_KEYS: &[&str] = &["localpeer", "members", "tls", "allow", "shards"];
const TLS_KEYS: &[&str] = &["cert", "key", "ca", "any_name"];
const MEMBER_KEYS: &[&str] = &["address", "shard"];
const MAX_PEERS: usize = 64;
const MAX_MEMBERS: usize = 64;
/// Most shards of a section (`shards`).
const MAX_SHARDS: u64 = 256;

/// `peers: { <имя>: { localpeer, members: { <имя>: { address } } } }`, в порядке файла.
pub(super) fn decode_peers(d: &mut Diags, node: &Node) -> Vec<PeersDef> {
    let Some(sections) = block(d, node) else { return Vec::new() };
    if sections.len() > MAX_PEERS {
        d.err(node.pos, format!("больше {MAX_PEERS} секций peers"), None);
        return Vec::new();
    }
    let mut out: Vec<PeersDef> = Vec::new();
    for s in sections {
        if !valid_ident(&s.key) {
            d.err(s.key_pos, format!("неверное имя секции peers \"{}\"", s.key), Some("буквы, цифры, _ - . (до 64)".into()));
            continue;
        }
        if out.iter().any(|p| p.name == s.key) {
            d.err(s.key_pos, format!("секция peers \"{}\" уже объявлена", s.key), None);
            continue;
        }
        let Some(f) = fields(d, &s.value, PEERS_KEYS) else { continue };
        let localpeer = match get(f, "localpeer") {
            Some(e) => text(d, &e.value).map(|t| Some(t.to_string())),
            None => Some(None),
        };
        let members = match get(f, "members") {
            Some(e) => decode_members(d, &e.value),
            None => {
                d.err(s.key_pos, format!("у секции peers \"{}\" нет members", s.key), None);
                None
            }
        };
        let tls = match get(f, "tls") {
            Some(e) => decode_tls(d, &e.value).map(Some),
            None => Some(None),
        };
        let allow = match get(f, "allow") {
            Some(e) => decode_allow(d, &e.value),
            None => Some(Vec::new()),
        };
        let shards = match get(f, "shards") {
            Some(e) => plain_typed(d, &e.value, "ожидалось целое число", parse_count).and_then(|n| {
                if (1..=MAX_SHARDS).contains(&n) {
                    Some(n as u32)
                } else {
                    d.err(e.value.pos, format!("shards: от 1 до {MAX_SHARDS}"), None);
                    None
                }
            }),
            None => Some(0),
        };
        if let (Some(localpeer), Some(members), Some(tls), Some(allow), Some(shards)) = (localpeer, members, tls, allow, shards) {
            for m in &members {
                // One mistake, one error: without shards the shard is the wrong thing, not too big.
                if shards == 0 && m.shard > 0 {
                    d.err(Pos { line: m.line, col: 1 }, format!("shard члена \"{}\" нужен shards в секции peers", m.name), None);
                } else if m.shard > shards {
                    d.err(Pos { line: m.line, col: 1 }, format!("shard {} члена \"{}\" больше shards {shards}", m.shard, m.name), None);
                }
            }
            out.push(PeersDef { name: s.key.clone(), localpeer, members, allow, shards, tls, file: d.file().to_string(), line: s.key_pos.line });
        }
    }
    out
}

/// The address of a member: IP and port, or a host name and port (looked up when it is needed).
fn decode_member_addr(d: &mut Diags, node: &Node) -> Option<Address> {
    let addr = typed(d, node, value::parse_address)?;
    if let Address::Unix(_) = addr {
        d.err(node.pos, "адрес члена не может быть unix-сокетом", Some("например 10.0.0.1:10000 или node2:10000".into()));
        return None;
    }
    Some(addr)
}

/// `allow: [10.0.0.0/8, 192.168.1.5]`: networks that may connect.
fn decode_allow(d: &mut Diags, node: &Node) -> Option<Vec<Net>> {
    let items = super::util::string_list(d, node, "allow")?;
    let mut out = Vec::with_capacity(items.len());
    let mut ok = true;
    for (text, pos) in items {
        match parse_net(&text) {
            Some(n) => out.push(n),
            None => {
                d.err(Pos { line: pos.line, col: pos.col }, format!("allow: \"{text}\" не адрес и не сеть"), Some("например 10.0.0.0/8 или 192.168.1.5".into()));
                ok = false;
            }
        }
    }
    ok.then_some(out)
}

/// `addr` or `addr/prefix`, IPv4 or IPv6.
fn parse_net(text: &str) -> Option<Net> {
    let (addr, prefix) = match text.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (text, None),
    };
    let addr: IpAddr = addr.parse().ok()?;
    let max = if addr.is_ipv4() { 32 } else { 128 };
    let prefix = match prefix {
        Some(p) => p.parse::<u8>().ok().filter(|&p| p <= max)?,
        None => max,
    };
    Some(Net { addr, prefix })
}

/// `tls: { cert, key, ca, any_name }`: the first three are required.
fn decode_tls(d: &mut Diags, node: &Node) -> Option<PeersTls> {
    let f = fields(d, node, TLS_KEYS)?;
    let cert = required(d, f, node.pos, "cert").and_then(|n| path_text(d, n));
    let key = required(d, f, node.pos, "key").and_then(|n| path_text(d, n));
    let ca = required(d, f, node.pos, "ca").and_then(|n| path_text(d, n));
    let any_name = match get(f, "any_name") {
        Some(e) => bool_value(d, &e.value),
        None => Some(false),
    };
    Some(PeersTls { cert: cert?, key: key?, ca: ca?, any_name: any_name? })
}

fn decode_members(d: &mut Diags, node: &Node) -> Option<Vec<PeerDef>> {
    let entries = block(d, node)?;
    if entries.len() > MAX_MEMBERS {
        d.err(node.pos, format!("больше {MAX_MEMBERS} членов в одной секции peers"), None);
        return None;
    }
    let mut out: Vec<PeerDef> = Vec::with_capacity(entries.len());
    let mut ok = true;
    for e in entries {
        if !valid_ident(&e.key) {
            d.err(e.key_pos, format!("неверное имя члена peers \"{}\"", e.key), Some("буквы, цифры, _ - . (до 64)".into()));
            ok = false;
            continue;
        }
        if out.iter().any(|m| m.name == e.key) {
            d.err(e.key_pos, format!("член peers \"{}\" уже объявлен", e.key), None);
            ok = false;
            continue;
        }
        let Some(f) = fields(d, &e.value, MEMBER_KEYS) else {
            ok = false;
            continue;
        };
        let Some(addr) = required(d, f, e.value.pos, "address") else {
            ok = false;
            continue;
        };
        let shard = match get(f, "shard") {
            Some(x) => match plain_typed(d, &x.value, "ожидалось целое число", parse_count) {
                Some(n) if (1..=MAX_SHARDS).contains(&n) => Some(n as u32),
                Some(_) => {
                    d.err(x.value.pos, format!("shard: от 1 до {MAX_SHARDS}; без shard член не получает шард"), None);
                    None
                }
                None => None,
            },
            None => Some(0),
        };
        match (decode_member_addr(d, addr), shard) {
            (Some(address), Some(shard)) => {
                out.push(PeerDef { name: e.key.clone(), address, shard, file: d.file().to_string(), line: e.key_pos.line });
            }
            _ => ok = false,
        }
    }
    ok.then_some(out)
}

/// Адреса, которые открывает эта машина: своего члена каждой секции, у которой есть таблицы. Чьё имя — имя
/// хоста, видно только там, где прокси работает: секции без `localpeer` здесь нет.
pub(super) fn opened(peers: &[PeersDef], tables: &[StickTableDef]) -> Vec<(Listener, Pos)> {
    let has_tables = |p: &&PeersDef| tables.iter().any(|t| t.peers.as_ref().is_some_and(|r| r.name == p.name));
    let own = |p: &PeersDef| {
        let m = p.members.iter().find(|m| Some(&m.name) == p.localpeer.as_ref())?;
        let pos = Pos { line: m.line, col: 1 };
        Some((Listener { addr: m.address.clone(), pos: Some(pos), default_label: None }, pos))
    };
    peers.iter().filter(has_tables).filter_map(own).collect()
}

/// Checks that `localpeer` names a member, and that every `peers` reference of a stick table
/// names a declared section.
pub(super) fn check_refs(d: &mut Diags, peers: &[PeersDef], tables: &[StickTableDef]) {
    for p in peers {
        if let Some(local) = &p.localpeer
            && !p.members.iter().any(|m| &m.name == local)
        {
            let at = Pos { line: p.line, col: 1 };
            d.err_in(&p.file, at, format!("localpeer \"{local}\" нет среди членов секции peers \"{}\"", p.name), Some("членом должно быть имя этой машины".into()));
        }
    }
    for t in tables {
        let Some(r) = &t.peers else { continue };
        if !peers.iter().any(|p| p.name == r.name) {
            d.err_in(&t.file, Pos { line: r.line, col: r.col }, format!("секция peers \"{}\" не объявлена", r.name), Some("объявите её в блоке peers".into()));
        }
    }
}
