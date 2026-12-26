//! `ssi` of sites and routes.

use crate::error::Diags;
use crate::model::*;
use crate::syntax::{Kind, Node};
use crate::value;

use super::util::{bool_value, content_types, fields, get, typed};

/// The largest `max_size`: a page that is on its way may hold as much.
const MOST: u64 = 16 << 20;

/// `on`, `off`, or a block.
pub(super) fn decode_ssi(d: &mut Diags, node: &Node) -> Option<SsiUse> {
    match &node.kind {
        Kind::Scalar { text, .. } if text == "off" => return Some(SsiUse::Off),
        Kind::Scalar { text, .. } if text == "on" => return Some(SsiUse::On(Ssi::default())),
        Kind::Scalar { .. } => {
            d.err(node.pos, "ssi: ожидалось on, off или блок", None);
            return None;
        }
        _ => {}
    }
    let entries = fields(d, node, &["types", "silent", "max_includes", "max_size", "timeout"])?;
    let default = Ssi::default();
    let types = match get(entries, "types") {
        Some(e) => content_types(d, &e.value),
        None => Some(default.types),
    };
    let silent = match get(entries, "silent") {
        Some(e) => bool_value(d, &e.value),
        None => Some(default.silent),
    };
    let max_includes = match get(entries, "max_includes") {
        Some(e) => typed(d, &e.value, |s| value::parse_count_in(s, "max_includes", 1, 1000)),
        None => Some(default.max_includes),
    };
    let max_size = match get(entries, "max_size") {
        Some(e) => typed(d, &e.value, value::parse_size).and_then(|size| {
            let fits = (1..=MOST).contains(&size.0);
            if !fits {
                d.err(e.value.pos, "ssi: max_size от 1 байта до 16m", None);
            }
            fits.then_some(size)
        }),
        None => Some(default.max_size),
    };
    let timeout = match get(entries, "timeout") {
        Some(e) => typed(d, &e.value, value::parse_duration),
        None => Some(default.timeout),
    };
    Some(SsiUse::On(Ssi { types: types?, silent: silent?, max_includes: max_includes?, max_size: max_size?, timeout: timeout? }))
}
