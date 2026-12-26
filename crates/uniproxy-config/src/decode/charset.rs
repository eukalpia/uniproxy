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

/// Whose key it is.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Of {
    Site,
    Route,
}

/// The rules of the key `charset`: `off`, a name, or `{ name, types }`. The rules of a route run before those
/// of its site, which find nothing to do then, whatever the route says.
pub(super) fn decode_charset(d: &mut Diags, entry: Option<&Entry>, of: Of) -> Option<Vec<RuleText>> {
    let Some(Entry { value: node, .. }) = entry else { return Some(Vec::new()) };
    let file = d.file().to_string();
    let rule = |text: String, pos: Pos| RuleText { text, file: file.clone(), line: pos.line, col: pos.col };
    let done = || rule(format!("set-var({OFF}) bool(true)"), node.pos);
    let (name, types) = match &node.kind {
        Kind::Scalar { text, .. } if text == "off" => return Some(vec![done()]),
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
    let types: Vec<String> = types
        .iter()
        .map(|t| match t.strip_suffix("/*") {
            Some("*") => "[^/;,[:space:]]+/[^;,[:space:]]+".to_owned(),
            Some(kind) => format!("{}/[^;,[:space:]]+", regex::escape(kind)),
            None => regex::escape(t),
        })
        .collect();
    // (The whole line: a comma may stand in a parameter. An answer that has two of them says something already.)
    const LINE: &str = "res.fhdr(content-type)";
    let wanted = format!("{{ {LINE} -m reg -i ^({})$ }} {{ res.fhdr_cnt(content-type) eq 1 }} !{{ var({OFF}) -m found }}", types.join("|"));
    let mut rules = vec![rule(format!("set-header Content-Type \"%[{LINE}]; charset={charset}\" if {wanted}"), node.pos)];
    rules.extend((of == Of::Route).then(done));
    Some(rules)
}
