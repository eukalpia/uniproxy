//! Блок `compress`: алгоритмы, типы и уровень сжатия.

use crate::error::Diags;
use crate::model::*;
use crate::syntax::{Kind, Node};
use crate::value;

use super::util::{fields, get, parse_count, plain_typed, string_list, typed};

const COMPRESS_KEYS: &[&str] = &["algorithms", "types", "min_size", "level"];

fn default_compress() -> Compress {
    Compress {
        algorithms: vec![CompressAlgo::Brotli, CompressAlgo::Gzip],
        types: Vec::new(),
        min_size: ByteSize(1024),
        level: None,
    }
}

/// `compress: on | off | {algorithms, types, min_size, level}`.
pub(super) fn decode_compress(d: &mut Diags, node: &Node) -> Option<Option<Compress>> {
    match &node.kind {
        Kind::Scalar { text, .. } if text == "on" => Some(Some(default_compress())),
        Kind::Scalar { text, .. } if text == "off" => Some(None),
        Kind::Map(_) => {
            let entries = fields(d, node, COMPRESS_KEYS)?;
            let mut c = default_compress();
            let mut ok = true;
            if let Some(e) = get(entries, "algorithms") {
                match string_list(d, &e.value, "algorithms") {
                    Some(list) => {
                        c.algorithms.clear();
                        for (name, pos) in list {
                            let a = match name.as_str() {
                                "br" => CompressAlgo::Brotli,
                                "gzip" => CompressAlgo::Gzip,
                                "deflate" => CompressAlgo::Deflate,
                                other => {
                                    d.err(pos, format!("неизвестный алгоритм \"{other}\""), Some("допустимо: br, gzip, deflate".into()));
                                    ok = false;
                                    continue;
                                }
                            };
                            if c.algorithms.contains(&a) {
                                d.err(pos, format!("алгоритм \"{name}\" указан дважды"), None);
                                ok = false;
                            }
                            c.algorithms.push(a);
                        }
                    }
                    None => ok = false,
                }
            }
            if let Some(e) = get(entries, "types") {
                match string_list(d, &e.value, "types") {
                    Some(list) => {
                        for (t, pos) in list {
                            let valid = t.split_once('/').is_some_and(|(a, b)| {
                                !a.is_empty() && !b.is_empty() && t.bytes().all(|c| c.is_ascii_graphic() && c != b';')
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
