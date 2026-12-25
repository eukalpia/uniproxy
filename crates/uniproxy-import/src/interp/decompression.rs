//! Директивы `decompression`: какие алгоритмы и режимы распаковки ждёт каждое направление.

use uniproxy_config::model::Opening;

use super::{Ctx, Proxy, wrong_section};
use crate::sections::{Directive, Kind};

/// Строки `decompression` секции, как написаны (имена алгоритмов как в haproxy.cfg).
#[derive(Debug, Clone, Default)]
pub struct DecompOpts {
    /// `algo-req`: имена и строка. Только у фронтенда.
    pub algo_req: Option<(Vec<String>, usize)>,
    /// `algo-res`: имена и строка. Только у бэкенда.
    pub algo_res: Option<(Vec<String>, usize)>,
    /// `mode-req`: режим и строка. Только у фронтенда.
    pub mode_req: Option<(Opening, usize)>,
    /// `mode-res`: режим и строка. Только у бэкенда.
    pub mode_res: Option<(Opening, usize)>,
}

const REQUEST_SIDE: &[Kind] = &[Kind::Frontend, Kind::Listen, Kind::Defaults];
const RESPONSE_SIDE: &[Kind] = &[Kind::Backend, Kind::Listen, Kind::Defaults];

/// `decompression algo-req|algo-res NAME ...` и `decompression mode-req|mode-res none|auto|always`.
pub(super) fn directive(p: &mut Proxy, d: &Directive, cx: &mut Ctx<'_>, inherited: bool) {
    let line = d.line;
    let args = &d.words[1..];
    match args {
        [kw, names @ ..] if kw.is("algo-req") || kw.is("algo-res") => {
            let allowed = if kw.is("algo-req") { REQUEST_SIDE } else { RESPONSE_SIDE };
            if wrong_section(p, d, cx, inherited, allowed) {
                return;
            }
            if names.is_empty() {
                return cx.diags.error(line, format!("decompression {}: нужен алгоритм gzip или deflate", kw.text));
            }
            let mut list = Vec::new();
            for w in names {
                match w.text.as_str() {
                    a @ ("gzip" | "deflate" | "raw-deflate") => list.push(a.to_string()),
                    "uslz-auto" => {
                        return cx.diags.error(line, "decompression uslz-auto не переносится: UniProxy распаковывает только HTTP, uslz-auto нужен для TCP");
                    }
                    other => {
                        return cx.diags.error(line, format!("decompression {}: алгоритм \"{other}\" не переносится; поддерживаются gzip, deflate, raw-deflate", kw.text));
                    }
                }
            }
            if kw.is("algo-req") {
                p.decompression.algo_req = Some((list, line));
            } else {
                p.decompression.algo_res = Some((list, line));
            }
        }
        [kw, mode] if kw.is("mode-req") || kw.is("mode-res") => {
            let allowed = if kw.is("mode-req") { REQUEST_SIDE } else { RESPONSE_SIDE };
            if wrong_section(p, d, cx, inherited, allowed) {
                return;
            }
            let opening = match mode.text.as_str() {
                "none" => Opening::Off,
                "auto" => Opening::Auto,
                "always" => Opening::Always,
                other => {
                    return cx.diags.error(line, format!("decompression {}: ожидалось none, auto или always, а не \"{other}\"", kw.text));
                }
            };
            if kw.is("mode-req") {
                p.decompression.mode_req = Some((opening, line));
            } else {
                p.decompression.mode_res = Some((opening, line));
            }
        }
        _ => cx.diags.error(line, "decompression: ожидалось algo-req, algo-res, mode-req или mode-res"),
    }
}
