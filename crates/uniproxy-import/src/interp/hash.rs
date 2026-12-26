//! Директивы `hash-type` и `hash-balance-factor`: метод хеширования и ограничение нагрузки.

use super::{wrong_section, Ctx, Proxy};
use crate::lexer::Word;
use crate::sections::{Directive, Kind};
use uniproxy_config::model::{HashConfig, HashFunction, HashMethod};

pub(super) fn hash_type_directive(p: &mut Proxy, d: &Directive, cx: &mut Ctx<'_>, inherited: bool) {
    let args = &d.words[1..];
    let line = d.line;
    if !wrong_section(p, d, cx, inherited, &[Kind::Defaults, Kind::Backend, Kind::Listen])
        && let Some(h) = parse_hash_type(args, line, cx)
    {
        p.hash_type = Some((h, line));
    }
}

pub(super) fn hash_factor_directive(p: &mut Proxy, d: &Directive, cx: &mut Ctx<'_>, inherited: bool) {
    let args = &d.words[1..];
    let line = d.line;
    if !wrong_section(p, d, cx, inherited, &[Kind::Defaults, Kind::Backend, Kind::Listen])
        && let Some(f) = parse_hash_factor(args, line, cx)
    {
        p.hash_factor = Some((f, line));
    }
}

/// `hash-preserve-affinity { always | maxconn | maxqueue }`
pub(super) fn affinity_directive(p: &mut Proxy, d: &Directive, cx: &mut Ctx<'_>, inherited: bool) {
    if wrong_section(p, d, cx, inherited, &[Kind::Defaults, Kind::Backend, Kind::Listen]) {
        return;
    }
    match d.words.get(1).map(|w| uniproxy_config::value::parse_affinity(&w.text)) {
        Some(Ok(affinity)) => p.hash_affinity = Some(affinity),
        _ => cx.diags.error(d.line, "hash-preserve-affinity: нужно always, maxconn или maxqueue"),
    }
}

/// `hash-type {map-based|consistent} [[<function>] avalanche]`, as in HAProxy `cfgparse-listen.c`.
/// `consistent` without a function implies sdbm with avalanche, `map-based` without one is plain sdbm.
fn parse_hash_type(args: &[Word], line: usize, cx: &mut Ctx<'_>) -> Option<HashConfig> {
    let method = match args.first().map(|w| w.text.as_str()) {
        Some("map-based") => HashMethod::MapBased,
        Some("consistent") => HashMethod::Consistent,
        Some("avalanche") => {
            cx.diags.error(line, "hash-type avalanche: экспериментальная форма не поддерживается; используйте \"hash-type map-based sdbm avalanche\"");
            return None;
        }
        _ => {
            cx.diags.error(line, "hash-type: поддерживаются только consistent и map-based");
            return None;
        }
    };
    let (function, avalanche) = match args.get(1) {
        None => (HashFunction::Sdbm, method == HashMethod::Consistent),
        Some(f) => {
            let function = match f.text.as_str() {
                "sdbm" => HashFunction::Sdbm,
                "djb2" => HashFunction::Djb2,
                "wt6" => HashFunction::Wt6,
                "crc32" => HashFunction::Crc32,
                "none" => HashFunction::None,
                other => {
                    cx.diags.error(line, format!("hash-type: неизвестная хеш-функция \"{other}\""));
                    return None;
                }
            };
            match args.get(2).map(|w| w.text.as_str()) {
                None => (function, false),
                Some("avalanche") => (function, true),
                Some(other) => {
                    cx.diags.error(line, format!("hash-type: модификатор только avalanche, а не \"{other}\""));
                    return None;
                }
            }
        }
    };
    Some(HashConfig { method, function, avalanche, balance_factor: None, key: Default::default(), affinity: Default::default() })
}

/// `hash-balance-factor <factor>`: 0 выключает; иначе как в HAProxy значение должно быть больше 100.
fn parse_hash_factor(args: &[Word], line: usize, cx: &mut Ctx<'_>) -> Option<Option<u32>> {
    let Some(word) = args.first() else {
        cx.diags.error(line, "hash-balance-factor: нужно целое число");
        return None;
    };
    let Ok(n) = word.text.parse::<u32>() else {
        cx.diags.error(line, format!("hash-balance-factor: ожидалось целое число, а не \"{}\"", word.text));
        return None;
    };
    match n {
        0 => Some(None),
        1..=100 => {
            cx.diags.error(line, format!("hash-balance-factor {n}: должно быть 0 или больше 100"));
            None
        }
        _ => Some(Some(n)),
    }
}
