//! `charset` of a site or a route: answers that do not say in what letters they are get it said. It is a rule
//! on the answers, and nothing else. No byte of a body changes.

use crate::error::{Diags, Pos};
use crate::model::*;
use crate::syntax::{Entry, Kind};

use super::util::{content_types, fields, get, required, text};

/// The types that are meant when none are named: those of nginx, and what is text besides.
const TYPES: [&str; 6] = ["text/html", "text/plain", "text/css", "text/xml", "text/javascript", "application/javascript"];

/// Said by a route to its site.
const OFF: &str = "txn.charset_off";

/// The rules of the key `charset`: `off`, a name, or `{ name, types }`. The rules of a route run before those
/// of its site, which find nothing to do then.
pub(super) fn decode_charset(d: &mut Diags, entry: Option<&Entry>) -> Option<Vec<RuleText>> {
    let Some(Entry { value: node, .. }) = entry else { return Some(Vec::new()) };
    let file = d.file().to_string();
    let rule = |text: String, pos: Pos| RuleText { text, file, line: pos.line, col: pos.col };
    let (name, types) = match &node.kind {
        Kind::Scalar { text, .. } if text == "off" => return Some(vec![rule(format!("set-var({OFF}) bool(true)"), node.pos)]),
        Kind::Map(_) => {
            let entries = fields(d, node, &["name", "types"])?;
            let types = match get(entries, "types") {
                Some(e) => content_types(d, &e.value)?,
                None => TYPES.map(str::to_owned).to_vec(),
            };
            (required(d, entries, node.pos, "name")?, types)
        }
        _ => (node, TYPES.map(str::to_owned).to_vec()),
    };
    let charset = text(d, name)?;
    if charset.is_empty() || charset.len() > 40 || !charset.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':')) {
        d.err(name.pos, format!("charset: \"{charset}\""), Some("имя кодировки, например utf-8, или off".into()));
        return None;
    }
    let types: Vec<String> = types.iter().map(|t| t.strip_suffix("/*").map_or_else(|| regex::escape(t), |kind| format!("{}/[^;,]+", regex::escape(kind)))).collect();
    let wanted = format!("{{ res.hdr(content-type) -m reg -i ^({})$ }} !{{ var({OFF}) -m found }}", types.join("|"));
    Some(vec![rule(format!("set-header Content-Type \"%[res.hdr(content-type)]; charset={charset}\" if {wanted}"), node.pos)])
}
