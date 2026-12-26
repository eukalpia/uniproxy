//! Блок `hash`: метод и функция хеширования и ограничение нагрузки (HAProxy `hash-type`,
//! `hash-balance-factor`).

use crate::error::Diags;
use crate::model::*;
use crate::syntax::Node;
use crate::value;

use super::util::{bool_value, fields, get, typed};

const HASH_KEYS: &[&str] = &["method", "function", "avalanche", "balance_factor", "key", "affinity"];

/// `hash: { method, function, avalanche, balance_factor, key, affinity }`. Все ключи необязательны.
pub(super) fn decode_hash(d: &mut Diags, node: &Node) -> Option<HashConfig> {
    let entries = fields(d, node, HASH_KEYS)?;
    let method = match get(entries, "method") {
        Some(e) => typed(d, &e.value, value::parse_hash_method),
        None => Some(HashMethod::default()),
    };
    let function = match get(entries, "function") {
        Some(e) => typed(d, &e.value, value::parse_hash_function),
        None => Some(HashFunction::default()),
    };
    let avalanche = match get(entries, "avalanche") {
        Some(e) => bool_value(d, &e.value),
        None => Some(function != Some(HashFunction::None)),
    };
    let balance_factor = match get(entries, "balance_factor") {
        Some(e) => typed(d, &e.value, value::parse_hash_balance_factor),
        None => Some(None),
    };
    let key = match get(entries, "key") {
        Some(e) => typed(d, &e.value, value::parse_node_key),
        None => Some(NodeKey::default()),
    };
    let affinity = match get(entries, "affinity") {
        Some(e) => typed(d, &e.value, value::parse_affinity),
        None => Some(Affinity::default()),
    };
    if key.is_some_and(|k| k != NodeKey::Name) && method.is_some_and(|m| m != HashMethod::Consistent) {
        d.err(node.pos, "hash.key нужен только с method: consistent", None);
    }
    Some(HashConfig {
        key: key?,
        method: method?,
        function: function?,
        avalanche: avalanche?,
        balance_factor: balance_factor?,
        affinity: affinity?,
    })
}
