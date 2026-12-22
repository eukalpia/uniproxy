//! Блок `cache` сайта.

use std::time::Duration;

use crate::error::Diags;
use crate::model::*;
use crate::syntax::Node;
use crate::value;

use super::util::{bool_value, fields, get, required, typed};

const CACHE_KEYS: &[&str] = &["size", "max_object", "max_age", "vary"];

/// `cache: { size, max_object, max_age, vary }`.
pub(super) fn decode_cache(d: &mut Diags, node: &Node) -> Option<SiteCache> {
    let entries = fields(d, node, CACHE_KEYS)?;
    let size = required(d, entries, node.pos, "size").and_then(|n| typed(d, n, value::parse_size));
    let max_object = match get(entries, "max_object") {
        Some(e) => typed(d, &e.value, value::parse_size).map(Some),
        None => Some(None),
    };
    let max_age = match get(entries, "max_age") {
        Some(e) => typed(d, &e.value, value::parse_duration),
        None => Some(Duration::from_secs(60)),
    };
    let vary = match get(entries, "vary") {
        Some(e) => bool_value(d, &e.value),
        None => Some(true),
    };
    let size = size?;
    let max_object = match max_object? {
        Some(m) if m.0 > size.0 / 2 => {
            d.err(node.pos, "max_object не может быть больше половины size", None);
            return None;
        }
        Some(m) => m,
        None => ByteSize((size.0 / 256).max(1)),
    };
    Some(SiteCache { size, max_object, max_age: max_age?, vary: vary? })
}
