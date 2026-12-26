//! Блоки `unique_id` и `captures`.

use crate::error::Diags;
use crate::model::*;
use crate::syntax::{Kind, Node};

use super::util::{LIST_MSG, fields, get, has_ctl, is_reserved_header, null_error, parse_count, plain_typed, required, text, valid_header_name};

const UNIQUE_ID_KEYS: &[&str] = &["format", "header"];
const CAPTURES_KEYS: &[&str] = &["request", "response"];
const CAPTURE_KEYS: &[&str] = &["header", "cookie", "len"];

/// Largest `len` of one capture (bytes). Bounds what a request can make the log keep.
const CAPTURE_MAX_LEN: u64 = 4096;
/// Most captures per direction.
const CAPTURE_MAX_COUNT: usize = 16;

/// `unique_id: { format, header }`.
pub(super) fn decode_unique_id(d: &mut Diags, node: &Node) -> Option<UniqueId> {
    let entries = fields(d, node, UNIQUE_ID_KEYS)?;
    let fmt = required(d, entries, node.pos, "format")?;
    let format = text(d, fmt)?;
    if format.is_empty() || has_ctl(format) {
        d.err(fmt.pos, "формат пуст или содержит управляющие символы", None);
        return None;
    }
    let header = match get(entries, "header") {
        None => None,
        Some(e) => {
            let h = text(d, &e.value)?;
            if !valid_header_name(h) {
                d.err(e.value.pos, format!("неверное имя заголовка \"{h}\""), None);
                return None;
            }
            if is_reserved_header(h) {
                d.err(e.value.pos, format!("заголовок {h} пишет сам прокси: его нельзя задать в unique_id.header"), None);
                return None;
            }
            Some(h.to_string())
        }
    };
    Some(UniqueId { format: format.to_string(), header })
}

/// `captures: { request: [ { header, len } ], response: [...] }`.
pub(super) fn decode_captures(d: &mut Diags, node: &Node) -> Option<Captures> {
    let entries = fields(d, node, CAPTURES_KEYS)?;
    let request = match get(entries, "request") {
        Some(e) => decode_capture_list(d, &e.value)?,
        None => Vec::new(),
    };
    let response = match get(entries, "response") {
        Some(e) => decode_capture_list(d, &e.value)?,
        None => Vec::new(),
    };
    Some(Captures { request, response })
}

fn decode_capture_list(d: &mut Diags, node: &Node) -> Option<Vec<CaptureSpec>> {
    let items = match &node.kind {
        Kind::Seq(items) => items,
        Kind::Invalid => return None,
        Kind::Null => {
            null_error(d, node);
            return None;
        }
        Kind::Scalar { .. } | Kind::Map(_) => {
            d.err(node.pos, LIST_MSG, Some("каждый захват — блок вида { header: x-id, len: 16 }".into()));
            return None;
        }
    };
    if items.len() > CAPTURE_MAX_COUNT {
        d.err(node.pos, format!("захватов больше {CAPTURE_MAX_COUNT}"), None);
        return None;
    }
    let mut out = Vec::new();
    for item in items {
        let Some(entries) = fields(d, item, CAPTURE_KEYS) else {
            continue;
        };
        // With a header: a header capture. Without: a declared slot (`declare capture`).
        let header = match get(entries, "header") {
            None => None,
            Some(h) => {
                let Some(header) = text(d, &h.value) else {
                    continue;
                };
                if !valid_header_name(header) {
                    d.err(h.value.pos, format!("неверное имя заголовка \"{header}\""), None);
                    continue;
                }
                Some(header.to_ascii_lowercase())
            }
        };
        // A cookie capture: a name without separators, that the `Cookie` and `Set-Cookie` fields use.
        let cookie = match get(entries, "cookie") {
            None => None,
            Some(c) => {
                let Some(name) = text(d, &c.value) else {
                    continue;
                };
                if name.is_empty() || name.contains(['=', ';', ',', ' ', '\t']) || has_ctl(name) {
                    d.err(c.value.pos, format!("неверное имя cookie \"{name}\""), None);
                    continue;
                }
                Some(name.to_string())
            }
        };
        if cookie.is_some() && header.is_some() {
            d.err(item.pos, "захват задаёт либо header, либо cookie, не оба", None);
            continue;
        }
        let Some(l) = required(d, entries, item.pos, "len") else {
            continue;
        };
        let Some(len) = plain_typed(d, l, "ожидалось целое число", parse_count) else {
            continue;
        };
        if len == 0 || len > CAPTURE_MAX_LEN {
            d.err(l.pos, format!("len должен быть от 1 до {CAPTURE_MAX_LEN}"), None);
            continue;
        }
        out.push(CaptureSpec { header, cookie, len: len as usize });
    }
    Some(out)
}
