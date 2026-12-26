//! `set-bandwidth-limit <name> [ limit { <size> | <expr> } ] [ period { <time> | <expr> } ]`.

use std::sync::Arc;

use uniproxy_acl::cond::Word;

use super::timing::time_arg;
use super::words::parse_bytes;
use super::{Cx, PResult, perr};
use crate::rule::{Action, BandwidthArg, SizeArg};

pub(super) fn set_bandwidth_limit(cx: &Cx) -> PResult<Action> {
    let name = cx.arg(0, "<name>")?;
    let Some(limit) = cx.acls.bandwidth().get(&name.text) else {
        return perr(name.pos, format!("no bandwidth limit has the name '{}'", name.text));
    };
    let (mut bytes, mut period) = (None, None);
    let mut at = 1;
    while let Some(w) = cx.args.get(at) {
        let what = w.text.as_str();
        if !matches!(what, "limit" | "period") {
            return perr(w.pos, format!("unexpected argument '{what}': expects 'limit' or 'period'"));
        }
        if limit.per().is_some() {
            return perr(w.pos, format!("'{}' is shared by many streams, so a rule cannot change its {what}", name.text));
        }
        match what {
            "limit" => bytes = Some(size_arg(cx, cx.arg(at + 1, "<size> or <expr>")?)?),
            _ => period = Some(time_arg(cx, cx.arg(at + 1, "<time> or <expr>")?)?),
        }
        at += 2;
    }
    let per = match limit.per() {
        None => None,
        Some(text) => match cx.acls.expr(text) {
            Ok(per) => {
                cx.note_expr(&per);
                Some(per)
            }
            Err(e) => return perr(name.pos, format!("the key of the bandwidth limit '{}', {text}: {}", name.text, e.message)),
        },
    };
    Ok(Action::SetBandwidth(Box::new(BandwidthArg { limit: Arc::clone(limit), bytes, period, per })))
}

/// A size of the rule line: a constant (`64k`, or a bare number of bytes), or else an expression,
/// which is read when the rule runs.
fn size_arg(cx: &Cx, w: &Word) -> PResult<SizeArg> {
    if w.text.starts_with(|c: char| c.is_ascii_digit()) {
        return parse_bytes(w).map(SizeArg::Const);
    }
    cx.expr(w).map(SizeArg::Expr)
}
