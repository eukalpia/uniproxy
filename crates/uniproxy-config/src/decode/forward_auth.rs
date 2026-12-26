//! The block `forward_auth`.

use crate::error::{Diags, first_at};
use crate::model::*;
use crate::syntax::{Kind, Node};

use super::util::{fields, get, is_reserved_header, required, string_list, text, valid_header_name, valid_ident};

const KEYS: &[&str] = &["route", "uri", "copy_headers"];

/// `off` or `{ route, uri, copy_headers }`.
pub(super) fn decode_forward_auth(d: &mut Diags, node: &Node) -> Option<AuthUse> {
    if let Kind::Scalar { .. } = &node.kind {
        if text(d, node)? == "off" {
            return Some(AuthUse::Off);
        }
        d.err(node.pos, "forward_auth: нужен блок с ключом route или off", Some("например { route: authelia, uri: /api/authz/forward-auth }".into()));
        return None;
    }
    let entries = fields(d, node, KEYS)?;
    let named = required(d, entries, node.pos, "route")?;
    let name = text(d, named)?;
    if !valid_ident(name) {
        d.err(named.pos, format!("неверное имя маршрута \"{name}\""), None);
        return None;
    }
    let route = RuleText { text: name.to_owned(), file: d.file().to_string(), line: named.pos.line, col: named.pos.col };
    let uri = match get(entries, "uri") {
        None => "/".to_owned(),
        Some(e) => {
            let uri = text(d, &e.value)?;
            if !uri.starts_with('/') || uri.starts_with("//") || uri.contains('#') || !uri.bytes().all(|b| (0x21..0x7f).contains(&b)) {
                d.err(e.value.pos, format!("forward_auth: неверный uri \"{uri}\""), Some("путь от /, без пробелов и #".into()));
                return None;
            }
            uri.to_owned()
        }
    };
    let copy_headers = match get(entries, "copy_headers") {
        None => Vec::new(),
        Some(e) => copied(d, &e.value)?,
    };
    Some(AuthUse::On(ForwardAuth { route, uri, copy_headers }))
}

fn copied(d: &mut Diags, node: &Node) -> Option<Vec<String>> {
    let mut out: Vec<(String, _)> = Vec::new();
    let mut ok = true;
    for (name, pos) in string_list(d, node, "copy_headers")? {
        let name = name.to_ascii_lowercase();
        if !valid_header_name(&name) {
            d.err(pos, format!("неверное имя заголовка \"{name}\""), None);
        } else if is_reserved_header(&name) {
            d.err(pos, format!("заголовок {name} пишет сам прокси: его нельзя взять из ответа"), None);
        } else if let Some((_, first)) = out.iter().find(|(n, _)| *n == name) {
            d.err(pos, format!("заголовок {name} уже назван"), Some(first_at(*first)));
        } else {
            out.push((name, pos));
            continue;
        }
        ok = false;
    }
    ok.then(|| out.into_iter().map(|(name, _)| name).collect())
}
