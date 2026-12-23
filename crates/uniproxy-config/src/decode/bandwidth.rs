//! Ограничения скорости: блок `bandwidth` и одноимённый ключ сайта, маршрута и TCP-листенера.

use std::time::Duration;

use crate::error::Diags;
use crate::model::*;
use crate::syntax::{Entry, Kind, Node};
use crate::value;

use super::util::{block, fields, get, string_list, text, typed, valid_ident};

const KEYS: &[&str] = &["download", "upload", "per", "min_size"];

/// `bandwidth: { <имя>: { download | upload, per, min_size } }`.
pub(super) fn decode_bandwidth(d: &mut Diags, node: &Node) -> Vec<BandwidthDef> {
    block(d, node).unwrap_or(&[]).iter().filter_map(|e| decode_limit(d, e)).collect()
}

fn decode_limit(d: &mut Diags, e: &Entry) -> Option<BandwidthDef> {
    if !valid_ident(&e.key) {
        d.err(e.key_pos, format!("неверное имя лимита \"{}\"", e.key), None);
        return None;
    }
    let f = fields(d, &e.value, KEYS)?;
    let (way, speed) = match (get(f, "download"), get(f, "upload")) {
        (Some(e), None) => (BandwidthWay::Download, e),
        (None, Some(e)) => (BandwidthWay::Upload, e),
        _ => {
            d.err(e.value.pos, "у лимита должен быть один из ключей download и upload", Some("например { download: 10m/s }".into()));
            return None;
        }
    };
    let speed: Option<(ByteSize, Duration)> = typed(d, &speed.value, value::parse_speed);
    let per = match get(f, "per") {
        Some(e) => text(d, &e.value).map(|t| Some(t.to_owned())),
        None => Some(None),
    };
    let min_size = match get(f, "min_size") {
        Some(e) => typed(d, &e.value, |s| value::parse_size_between(s, "min_size", 1, 64 << 10)),
        None => Some(BandwidthDef::DEFAULT_MIN_SIZE),
    };
    let (bytes, period) = speed?;
    Some(BandwidthDef { name: e.key.clone(), way, bytes: bytes.0, period, per: per?, min_size: min_size?, file: d.file().to_string(), line: e.key_pos.line })
}

/// `bandwidth: <имя>` или список имён у сайта, маршрута и TCP-листенера: то же, что правила
/// `set-bandwidth-limit <имя>` перед всеми другими `rules`. `phase` — слово, с которого
/// начинаются правила этого списка.
pub(super) fn limits_first(d: &mut Diags, entries: &[Entry], phase: &str, rules: Option<Vec<RuleText>>) -> Option<Vec<RuleText>> {
    let Some(e) = get(entries, "bandwidth") else { return rules };
    let names = match &e.value.kind {
        Kind::Scalar { .. } => vec![(text(d, &e.value)?.to_owned(), e.value.pos)],
        _ => string_list(d, &e.value, "bandwidth")?,
    };
    let mut all = Vec::new();
    for (name, pos) in names {
        if !valid_ident(&name) {
            d.err(pos, format!("неверное имя лимита \"{name}\""), Some("лимиты объявляются в блоке bandwidth верхнего уровня".into()));
            return None;
        }
        all.push(RuleText { text: format!("{phase}set-bandwidth-limit {name}"), file: d.file().to_string(), line: pos.line, col: pos.col });
    }
    all.extend(rules?);
    Some(all)
}
