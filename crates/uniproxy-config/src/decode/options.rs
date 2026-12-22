//! Блок `options` сайта.

use crate::error::Diags;
use crate::model::*;
use crate::syntax::Node;

use super::util::{bool_value, fields, get, text, valid_header_name};

const SITE_OPTIONS_KEYS: &[&str] =
    &["connection", "dontlog_normal", "originalto", "send_name_header", "restrict_req_hdr_names"];

/// `options: { connection, dontlognull, dontlog_normal, originalto, send_name_header,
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
    if let Some(e) = get(entries, "send_name_header") {
        match text(d, &e.value) {
            Some(h) if valid_header_name(h) => o.send_name_header = Some(h.to_string()),
            Some(h) => {
                d.err(e.value.pos, format!("неверное имя заголовка \"{h}\""), None);
                ok = false;
            }
            None => ok = false,
        }
    }
    if let Some(e) = get(entries, "restrict_req_hdr_names") {
        match text(d, &e.value) {
            Some("preserve") => o.restrict_req_hdr_names = RestrictHdrNames::Preserve,
            Some("delete") => o.restrict_req_hdr_names = RestrictHdrNames::Delete,
            Some("reject") => o.restrict_req_hdr_names = RestrictHdrNames::Reject,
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
