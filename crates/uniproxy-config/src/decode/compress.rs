//! `compress`: алгоритмы, типы и уровень сжатия; `decompress`: что распаковывается.

use crate::error::Diags;
use crate::model::*;
use crate::syntax::{Kind, Node};
use crate::value;

use super::util::{bool_value, fields, get, parse_count, plain_typed, string_list, text, typed};

const COMPRESS_KEYS: &[&str] = &["algorithms", "types", "min_size", "level", "offload", "requests"];
const DECOMPRESS_KEYS: &[&str] = &["request", "response", "algorithms", "max_ratio"];

fn default_compress() -> Compress {
    Compress {
        algorithms: vec![CompressAlgo::Brotli, CompressAlgo::Gzip],
        types: Vec::new(),
        min_size: ByteSize(1024),
        level: None,
        offload: false,
        requests: None,
    }
}

/// A list of algorithms, each of which is among `known`.
fn algorithms(d: &mut Diags, node: &Node, known: &[&str]) -> Option<Vec<CompressAlgo>> {
    let (mut all, mut ok) = (Vec::new(), true);
    for (name, pos) in string_list(d, node, "algorithms")? {
        let Some(algo) = algorithm(&name).filter(|_| known.contains(&name.as_str())) else {
            d.err(pos, format!("неизвестный алгоритм \"{name}\""), Some(format!("допустимо: {}", known.join(", "))));
            ok = false;
            continue;
        };
        if all.contains(&algo) {
            d.err(pos, format!("алгоритм \"{name}\" указан дважды"), None);
            ok = false;
        }
        all.push(algo);
    }
    ok.then_some(all)
}

fn algorithm(name: &str) -> Option<CompressAlgo> {
    match name {
        "br" => Some(CompressAlgo::Brotli),
        "gzip" => Some(CompressAlgo::Gzip),
        "deflate" => Some(CompressAlgo::Deflate),
        _ => None,
    }
}

/// `decompress: {request, response, algorithms, max_ratio}`, or `off`.
pub(super) fn decode_decompress(d: &mut Diags, node: &Node) -> Option<Option<Decompress>> {
    match &node.kind {
        Kind::Scalar { text, .. } if text == "off" => return Some(None),
        Kind::Map(_) => {}
        Kind::Invalid => return None,
        _ => {
            d.err(node.pos, "ожидалось off или блок", Some("например decompress: { request: auto }".into()));
            return None;
        }
    }
    let entries = fields(d, node, DECOMPRESS_KEYS)?;
    let mut opening = |key: &str| {
        let Some(e) = get(entries, key) else { return Some(Opening::Off) };
        match text(d, &e.value)? {
            "off" => Some(Opening::Off),
            "auto" => Some(Opening::Auto),
            "always" => Some(Opening::Always),
            other => {
                d.err(e.value.pos, format!("неизвестное значение {key} \"{other}\""), Some("допустимо: off, auto, always".into()));
                None
            }
        }
    };
    let (request, response) = (opening("request"), opening("response"));
    let algorithms = match get(entries, "algorithms") {
        Some(e) => algorithms(d, &e.value, &["gzip", "deflate"]),
        None => Some(vec![CompressAlgo::Gzip, CompressAlgo::Deflate]),
    };
    let max_ratio = match get(entries, "max_ratio") {
        None => Some(Some(100)),
        Some(e) if matches!(&e.value.kind, Kind::Scalar { text, .. } if text == "off") => Some(None),
        Some(e) => match plain_typed(d, &e.value, "ожидалось целое число или off", parse_count) {
            Some(n @ 1..=10_000) => Some(Some(n as u32)),
            Some(_) => {
                d.err(e.value.pos, "max_ratio должен быть от 1 до 10000", Some("или off — без предела".into()));
                None
            }
            None => None,
        },
    };
    let all = Decompress { request: request?, response: response?, algorithms: algorithms?, max_ratio: max_ratio? };
    if all.request == Opening::Off && all.response == Opening::Off {
        d.err(node.pos, "decompress ничего не распаковывает", Some("нужно request или response: auto либо always".into()));
        return None;
    }
    Some(Some(all))
}

/// `compress: on | off | {algorithms, types, min_size, level, requests}`.
pub(super) fn decode_compress(d: &mut Diags, node: &Node) -> Option<Option<Compress>> {
    match &node.kind {
        Kind::Scalar { text, .. } if text == "on" => Some(Some(default_compress())),
        Kind::Scalar { text, .. } if text == "off" => Some(None),
        Kind::Map(_) => {
            let entries = fields(d, node, COMPRESS_KEYS)?;
            let mut c = default_compress();
            let mut ok = true;
            if let Some(e) = get(entries, "offload") {
                match bool_value(d, &e.value) {
                    Some(on) => c.offload = on,
                    None => ok = false,
                }
            }
            if let Some(e) = get(entries, "requests") {
                match text(d, &e.value).map(|name| (algorithm(name), name)) {
                    Some((None, "off")) => {}
                    Some((None, name)) => {
                        d.err(e.value.pos, format!("неизвестный алгоритм \"{name}\""), Some("допустимо: off, gzip, deflate, br".into()));
                        ok = false;
                    }
                    Some((algo, _)) => c.requests = algo,
                    None => ok = false,
                }
            }
            if let Some(e) = get(entries, "algorithms") {
                // None at all: only requests are compressed.
                let none = c.requests.is_some() && matches!(&e.value.kind, Kind::Scalar { text, .. } if text == "off");
                match if none { Some(Vec::new()) } else { algorithms(d, &e.value, &["br", "gzip", "deflate"]) } {
                    Some(list) => c.algorithms = list,
                    None => ok = false,
                }
            }
            if let Some(e) = get(entries, "types") {
                match string_list(d, &e.value, "types") {
                    Some(list) => {
                        for (t, pos) in list {
                            let valid = t.split_once('/').is_some_and(|(a, b)| {
                                !a.is_empty() && !b.is_empty() && !b.contains('/') && t.bytes().all(|c| c.is_ascii_graphic() && c != b';')
                            });
                            if valid {
                                c.types.push(t.to_ascii_lowercase());
                            } else {
                                d.err(pos, format!("неверный тип содержимого \"{t}\""), Some("вида text/html, text/* или application/json".into()));
                                ok = false;
                            }
                        }
                    }
                    None => ok = false,
                }
            }
            if let Some(e) = get(entries, "min_size") {
                match typed(d, &e.value, value::parse_size) {
                    Some(v) => c.min_size = v,
                    None => ok = false,
                }
            }
            if let Some(e) = get(entries, "level") {
                match plain_typed(d, &e.value, "ожидалось целое число", parse_count) {
                    Some(v) if (1..=11).contains(&v) => c.level = Some(v as u32),
                    Some(_) => {
                        d.err(e.value.pos, "level должен быть от 1 до 11", Some("gzip/deflate: 1–9, br: 1–11; больше — ограничивается".into()));
                        ok = false;
                    }
                    None => ok = false,
                }
            }
            ok.then_some(Some(c))
        }
        Kind::Invalid => None,
        _ => {
            d.err(node.pos, "ожидалось on, off или блок", Some("например compress: on".into()));
            None
        }
    }
}
