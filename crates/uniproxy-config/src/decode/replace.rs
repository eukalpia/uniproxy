//! `replace` of sites and routes.

use crate::error::{Diags, Pos, first_at};
use crate::model::*;
use crate::syntax::{Kind, Node};

use super::util::{LIST_MSG, bool_value, content_types, fields, get, required, text};

/// (As uniproxy-replace has them.)
const MOST_STRINGS: usize = 100;
const LONGEST: usize = 1024;
/// The longest text in the place of a string.
const LONGEST_TEXT: usize = 64 * 1024;

/// `off`, a list of `{ from, to, once }`, or a block with such a list in `strings`, and `before` and `after`.
pub(super) fn decode_replace(d: &mut Diags, node: &Node) -> Option<ReplaceUse> {
    let default = || vec!["text/html".to_owned()];
    let (mut before, mut after) = (None, None);
    let (strings, types, ignore_case) = match &node.kind {
        Kind::Scalar { text, .. } if text == "off" => return Some(ReplaceUse::Off),
        Kind::Map(_) => {
            let entries = fields(d, node, &["before", "after", "strings", "types", "ignore_case"])?;
            for (key, slot) in [("before", &mut before), ("after", &mut after)] {
                if let Some(e) = get(entries, key) {
                    *slot = Some(decode_text(d, &e.value, key)?);
                }
            }
            let ignore_case = match get(entries, "ignore_case") {
                Some(e) => bool_value(d, &e.value),
                None => Some(false),
            };
            let types = match get(entries, "types") {
                Some(e) => content_types(d, &e.value),
                None => Some(default()),
            };
            let strings = match get(entries, "strings") {
                None if before.is_some() || after.is_some() => Some(Vec::new()),
                _ => required(d, entries, node.pos, "strings").and_then(|list| decode_strings(d, list, ignore_case.unwrap_or(false))),
            };
            (strings, types, ignore_case)
        }
        _ => (decode_strings(d, node, false), Some(default()), Some(false)),
    };
    Some(ReplaceUse::On(Replace { before, after, strings: strings?, types: types?, ignore_case: ignore_case? }))
}

fn decode_strings(d: &mut Diags, node: &Node, ignore_case: bool) -> Option<Vec<Replacement>> {
    let items = match &node.kind {
        Kind::Seq(items) => items,
        Kind::Invalid => return None,
        _ => {
            d.err(node.pos, LIST_MSG, Some("например replace: [{ from: \"http://old\", to: \"https://new\" }]".into()));
            return None;
        }
    };
    if items.is_empty() || items.len() > MOST_STRINGS {
        d.err(node.pos, format!("replace: строк должно быть от 1 до {MOST_STRINGS}"), None);
        return None;
    }
    let mut out: Vec<(Replacement, Pos)> = Vec::new();
    let mut ok = true;
    for item in items {
        let Some((one, pos)) = decode_one(d, item) else {
            ok = false;
            continue;
        };
        let same = |other: &str| if ignore_case { other.eq_ignore_ascii_case(&one.from) } else { other == one.from };
        if let Some((_, first)) = out.iter().find(|(r, _)| same(&r.from)) {
            d.err(pos, format!("replace: строка \"{}\" уже есть", one.from.escape_debug()), Some(first_at(*first)));
            ok = false;
        }
        out.push((one, pos));
    }
    ok.then(|| out.into_iter().map(|(r, _)| r).collect())
}

/// A text that is put into a body.
fn decode_text(d: &mut Diags, node: &Node, key: &str) -> Option<RuleText> {
    let given = text(d, node)?;
    if given.len() > LONGEST_TEXT {
        d.err(node.pos, format!("replace: {key} не длиннее 64k"), None);
        return None;
    }
    Some(RuleText { text: given.to_owned(), file: d.file().to_string(), line: node.pos.line, col: node.pos.col })
}

fn decode_one(d: &mut Diags, node: &Node) -> Option<(Replacement, Pos)> {
    let entries = fields(d, node, &["from", "to", "once"])?;
    let from = required(d, entries, node.pos, "from").and_then(|n| {
        let from = text(d, n)?;
        if from.is_empty() || from.len() > LONGEST {
            d.err(n.pos, format!("replace: from должен быть от 1 до {LONGEST} байт"), None);
            return None;
        }
        Some((from.to_owned(), n.pos))
    });
    let to = required(d, entries, node.pos, "to").and_then(|n| decode_text(d, n, "to"));
    let once = match get(entries, "once") {
        Some(e) => bool_value(d, &e.value),
        None => Some(false),
    };
    let (from, pos) = from?;
    Some((Replacement { from, to: to?, once: once? }, pos))
}
