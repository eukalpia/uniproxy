//! Директива `compression`: алгоритмы, типы, размеры и направления сжатия.

use super::{Ctx, Proxy};
use crate::lexer::Word;

/// Какие тела сжимаются: `compression direction` (устаревшее) задаёт это явно.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Request,
    Response,
    Both,
}

/// Строки `compression`, кроме `algo`, `algo-res` и `type`/`type-res`, которые лежат в `Proxy`.
#[derive(Debug, Clone, Default)]
pub struct CompressOpts {
    /// `algo-req NAME`: одно имя, и строка. HAProxy читает только первое имя.
    pub algo_req: Option<(String, usize)>,
    /// `type-req`: типы запросов и строка.
    pub types_req: Option<(Vec<String>, usize)>,
    /// `minsize-req` в байтах, и строка.
    pub minsize_req: Option<(u64, usize)>,
    /// `minsize-res` в байтах, и строка.
    pub minsize_res: Option<(u64, usize)>,
    /// `direction`, и строка.
    pub direction: Option<(Direction, usize)>,
    pub offload: bool,
}

/// `compression algo ...` / `algo-req` / `algo-res` / `type` / `type-req` / `type-res` / `minsize-*` /
/// `direction` / `offload`.
pub(super) fn compression(p: &mut Proxy, args: &[Word], line: usize, cx: &mut Ctx<'_>) {
    match args {
        [kw, names @ ..] if (kw.is("algo") || kw.is("algo-res")) && !names.is_empty() => {
            let mut algos = Vec::new();
            for w in names {
                match w.text.as_str() {
                    a @ ("gzip" | "deflate" | "br" | "identity") => algos.push(a.to_string()),
                    "raw-deflate" => {
                        cx.diags.error(line, "compression algo raw-deflate не переносится: UniProxy не умеет raw deflate, нужен gzip, deflate или br");
                        return;
                    }
                    other => {
                        cx.diags.error(line, format!("compression algo {other}: алгоритм не переносится; поддерживаются gzip, deflate, br"));
                        return;
                    }
                }
            }
            p.compress_algos = Some((algos, line));
        }
        [kw, name, extra @ ..] if kw.is("algo-req") => {
            let name = name.text.as_str();
            match name {
                "gzip" | "deflate" | "br" | "identity" => {}
                "raw-deflate" => {
                    return cx.diags.error(line, "compression algo-req raw-deflate не переносится: UniProxy не умеет raw deflate, нужен gzip, deflate или br");
                }
                other => {
                    return cx.diags.error(line, format!("compression algo-req {other}: алгоритм не переносится; поддерживаются gzip, deflate, br"));
                }
            }
            if !extra.is_empty() {
                cx.diags.warn(line, "compression algo-req берёт один алгоритм: HAProxy читает первое имя, остальные не используются");
            }
            p.compress.algo_req = Some((name.to_string(), line));
        }
        [kw] if kw.is("algo-req") => cx.diags.error(line, "compression algo-req: нужен алгоритм gzip, deflate или br"),
        [kw, types @ ..] if (kw.is("type") || kw.is("type-res")) && !types.is_empty() => {
            if let Some(list) = types_of(types, line, cx) {
                p.compress_types = Some((list, line));
            }
        }
        [kw, types @ ..] if kw.is("type-req") && !types.is_empty() => {
            if let Some(list) = types_of(types, line, cx) {
                p.compress.types_req = Some((list, line));
            }
        }
        [kw, value] if kw.is("minsize-req") || kw.is("minsize-res") => match minsize(&value.text) {
            Some(bytes) if kw.is("minsize-req") => p.compress.minsize_req = Some((bytes, line)),
            Some(bytes) => p.compress.minsize_res = Some((bytes, line)),
            None => cx.diags.error(line, format!("compression {}: неверный размер \"{}\"", kw.text, value.text)),
        },
        [kw, value] if kw.is("direction") => match value.text.as_str() {
            "request" => p.compress.direction = Some((Direction::Request, line)),
            "response" => p.compress.direction = Some((Direction::Response, line)),
            "both" => p.compress.direction = Some((Direction::Both, line)),
            other => cx.diags.error(line, format!("compression direction \"{other}\": ожидалось request, response или both")),
        },
        [kw] if kw.is("offload") => p.compress.offload = true,
        _ => cx.diags.error(
            line,
            "compression: ожидалось algo, algo-req, algo-res, type, type-req, type-res, minsize-req, minsize-res, direction или offload",
        ),
    }
}

/// The MIME types of `type` lines: each has a slash.
fn types_of(types: &[Word], line: usize, cx: &mut Ctx<'_>) -> Option<Vec<String>> {
    if let Some(bad) = types.iter().find(|t| !t.text.contains('/')) {
        cx.diags.error(line, format!("compression type \"{}\": нужен тип вида text/html", bad.text));
        return None;
    }
    Some(types.iter().map(|t| t.text.to_ascii_lowercase()).collect())
}

/// A size in bytes, as HAProxy reads it: digits, and optionally k, m or g. Zero is a size too.
fn minsize(text: &str) -> Option<u64> {
    let (digits, shift) = match text.as_bytes().last() {
        Some(b'k' | b'K') => (&text[..text.len() - 1], 10),
        Some(b'm' | b'M') => (&text[..text.len() - 1], 20),
        Some(b'g' | b'G') => (&text[..text.len() - 1], 30),
        _ => (text, 0),
    };
    digits.parse::<u64>().ok()?.checked_mul(1 << shift)
}
