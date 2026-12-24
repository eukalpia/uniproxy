//! Секции `peers`: члены и локальный член. Ссылки стик-таблиц на них проверяются здесь же.

use crate::error::{Diags, Pos};
use crate::model::*;
use crate::syntax::Node;

use super::listen::decode_listen_addr;
use super::util::{block, fields, get, required, text, valid_ident};
use std::path::PathBuf;

const PEERS_KEYS: &[&str] = &["localpeer", "members", "tls"];
const TLS_KEYS: &[&str] = &["cert", "key", "ca"];
const MEMBER_KEYS: &[&str] = &["address"];
const MAX_PEERS: usize = 64;
const MAX_MEMBERS: usize = 64;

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
        if let (Some(localpeer), Some(members), Some(tls)) = (localpeer, members, tls) {
            out.push(PeersDef { name: s.key.clone(), localpeer, members, tls, file: d.file().to_string(), line: s.key_pos.line });
        }
    }
    out
}

/// `tls: { cert, key, ca }`: all three are required.
fn decode_tls(d: &mut Diags, node: &Node) -> Option<PeersTls> {
    let f = fields(d, node, TLS_KEYS)?;
    let cert = required(d, f, node.pos, "cert").and_then(|n| text(d, n)).map(PathBuf::from);
    let key = required(d, f, node.pos, "key").and_then(|n| text(d, n)).map(PathBuf::from);
    let ca = required(d, f, node.pos, "ca").and_then(|n| text(d, n)).map(PathBuf::from);
    Some(PeersTls { cert: cert?, key: key?, ca: ca? })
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
        match decode_listen_addr(d, addr) {
            Some(address @ (Address::Ip(_) | Address::Any { .. })) => {
                out.push(PeerDef { name: e.key.clone(), address, file: d.file().to_string(), line: e.key_pos.line });
            }
            Some(_) => {
                d.err(addr.pos, format!("адрес члена \"{}\" должен быть IP:порт", e.key), Some("например 10.0.0.1:10000".into()));
                ok = false;
            }
            None => ok = false,
        }
    }
    ok.then_some(out)
}

/// Checks that `localpeer` names a member, and that every `peers` reference of a stick table
/// names a declared section.
pub(super) fn check_refs(d: &mut Diags, peers: &[PeersDef], tables: &[StickTableDef]) {
    for p in peers {
        if let Some(local) = &p.localpeer
            && !p.members.iter().any(|m| &m.name == local)
        {
            let at = Pos { line: p.line, col: 1 };
            d.err(at, format!("localpeer \"{local}\" нет среди членов секции peers \"{}\"", p.name), Some("членом должно быть имя этой машины".into()));
        }
    }
    for t in tables {
        let Some(r) = &t.peers else { continue };
        if !peers.iter().any(|p| p.name == r.name) {
            d.err(Pos { line: r.line, col: r.col }, format!("секция peers \"{}\" не объявлена", r.name), Some("объявите её в блоке peers".into()));
        }
    }
}
