//! Блок `options` сайта.

use crate::error::Diags;
use crate::model::*;
use crate::syntax::{Kind, Node};

use super::util::{bool_value, fields, get, is_reserved_header, text, valid_header_name};

const SITE_OPTIONS_KEYS: &[&str] =
    &["connection", "dontlog_normal", "originalto", "forwarded", "send_name_header", "restrict_req_hdr_names"];

const FORWARDED: [(&str, ForwardedParam); 6] = [
    ("proto", ForwardedParam::Proto),
    ("host", ForwardedParam::Host),
    ("by", ForwardedParam::By),
    ("by_port", ForwardedParam::ByPort),
    ("for", ForwardedParam::For),
    ("for_port", ForwardedParam::ForPort),
];

/// `forwarded: true` (протокол и адрес клиента, как `option forwarded` без аргументов) или
/// список параметров.
fn decode_forwarded(d: &mut Diags, node: &Node) -> Option<Vec<ForwardedParam>> {
    let Kind::Seq(items) = &node.kind else {
        return bool_value(d, node).map(|on| if on { vec![ForwardedParam::Proto, ForwardedParam::For] } else { Vec::new() });
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let name = text(d, item)?;
        let Some((_, p)) = FORWARDED.iter().find(|(n, _)| *n == name) else {
            d.err(item.pos, format!("параметр \"{name}\" неизвестен"), Some("proto, host, by, by_port, for или for_port".into()));
            return None;
        };
        out.push(*p);
    }
    Some(out)
}

/// `options: { connection, dontlog_normal, originalto, forwarded, send_name_header,
/// restrict_req_hdr_names }`.
pub(super) fn decode_site_options(d: &mut Diags, node: &Node) -> Option<SiteOptions> {
    let entries = fields(d, node, SITE_OPTIONS_KEYS)?;
    let mut o = SiteOptions::default();
    let mut ok = true;
    if let Some(e) = get(entries, "connection") {
        let conn = match text(d, &e.value) {
            Some("keep-alive") => Some(ConnMode::KeepAlive),
            Some("close") => Some(ConnMode::Close),
            Some("server-close") => Some(ConnMode::ServerClose),
            Some(other) => {
                d.err(
                    e.value.pos,
                    format!("connection \"{other}\" неизвестен"),
                    Some("keep-alive, close или server-close".into()),
                );
                None
            }
            None => None,
        };
        match conn {
            Some(c) => o.connection = c,
            None => ok = false,
        }
    }
    for (key, slot) in [
        ("dontlog_normal", &mut o.dontlog_normal),
        ("originalto", &mut o.originalto),
    ] {
        if let Some(e) = get(entries, key) {
            match bool_value(d, &e.value) {
                Some(v) => *slot = v,
                None => ok = false,
            }
        }
    }
    if let Some(e) = get(entries, "forwarded") {
        match decode_forwarded(d, &e.value) {
            Some(v) => o.forwarded = v,
            None => ok = false,
        }
    }
    if let Some(e) = get(entries, "send_name_header") {
        match text(d, &e.value) {
            Some(h) if !valid_header_name(h) => {
                d.err(e.value.pos, format!("неверное имя заголовка \"{h}\""), None);
                ok = false;
            }
            Some(h) if is_reserved_header(h) => {
                d.err(e.value.pos, format!("заголовок {h} пишет сам прокси: его нельзя задать в send_name_header"), None);
                ok = false;
            }
            Some(h) => o.send_name_header = Some(h.to_string()),
            None => ok = false,
        }
    }
    if let Some(e) = get(entries, "restrict_req_hdr_names") {
        match text(d, &e.value) {
            Some("preserve") => o.restrict_req_hdr_names = Some(RestrictHdrNames::Preserve),
            Some("delete") => o.restrict_req_hdr_names = Some(RestrictHdrNames::Delete),
            Some("reject") => o.restrict_req_hdr_names = Some(RestrictHdrNames::Reject),
            Some(other) => {
                d.err(
                    e.value.pos,
                    format!("restrict_req_hdr_names \"{other}\" неизвестен"),
                    Some("preserve, delete или reject".into()),
                );
                ok = false;
            }
            None => ok = false,
        }
    }
    ok.then_some(o)
}
