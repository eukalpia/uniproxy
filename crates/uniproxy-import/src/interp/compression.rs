//! Директива `compression`: алгоритмы и типы сжатия.

use super::{Ctx, Proxy};
use crate::lexer::Word;

/// `compression algo ...` / `compression type ...` / `compression offload`.
pub(super) fn compression(p: &mut Proxy, args: &[Word], line: usize, cx: &mut Ctx<'_>) {
    match args {
        [kw, names @ ..] if kw.is("algo") && !names.is_empty() => {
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
        [kw, types @ ..] if kw.is("type") && !types.is_empty() => {
            if let Some(bad) = types.iter().find(|t| !t.text.contains('/')) {
                cx.diags.error(
                    line,
                    format!(
                        "compression type \"{}\": нужен тип вида text/html",
                        bad.text
                    ),
                );
                return;
            }
            p.compress_types = Some((
                types.iter().map(|t| t.text.to_ascii_lowercase()).collect(),
                line,
            ));
        }
        [kw] if kw.is("offload") => cx.diags.warn(
            line,
            "compression offload не переносится: UniProxy сжимает ответы сам",
        ),
        _ => cx.diags.error(
            line,
            "compression: ожидалось algo ..., type ... или offload",
        ),
    }
}
