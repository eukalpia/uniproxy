//! `normalize-uri <normalizer> [full | strict]` (configuration.txt 4.4).

use super::{Cx, PResult, perr};
use crate::rule::Action;
use crate::uri::normalize::Normalizer;

pub(super) fn normalize_uri(cx: &Cx) -> PResult<Action> {
    let w = cx.arg(0, "<normalizer>")?;
    let mut n = match w.text.as_str() {
        "fragment-encode" => Normalizer::FragmentEncode,
        "fragment-strip" => Normalizer::FragmentStrip,
        "path-merge-slashes" => Normalizer::PathMergeSlashes,
        "path-strip-dot" => Normalizer::PathStripDot,
        "path-strip-dotdot" => Normalizer::PathStripDotDot { full: false },
        "percent-decode-unreserved" => Normalizer::PercentDecodeUnreserved { strict: false },
        "percent-to-uppercase" => Normalizer::PercentToUppercase { strict: false },
        "query-sort-by-name" => Normalizer::QuerySortByName,
        other => return perr(w.pos, format!("unknown normalizer '{other}'")),
    };
    if let Some(opt) = cx.args.get(1) {
        let known = match (&mut n, opt.text.as_str()) {
            (Normalizer::PathStripDotDot { full }, "full") => {
                *full = true;
                true
            }
            (Normalizer::PercentDecodeUnreserved { strict } | Normalizer::PercentToUppercase { strict }, "strict") => {
                *strict = true;
                true
            }
            _ => false,
        };
        if !known {
            return perr(opt.pos, format!("unexpected argument '{}'", opt.text));
        }
    }
    cx.no_more(2)?;
    Ok(Action::Normalize(n))
}
