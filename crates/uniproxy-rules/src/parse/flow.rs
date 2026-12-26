//! `expect-proxy`, and the `no-warn` option that some actions accept.

use crate::rule::Action;
use super::{Cx, PResult, perr};

/// `no-warn`, at argument `from` or nothing.
pub(super) fn optional_no_warn(cx: &Cx, from: usize) -> PResult<()> {
    match cx.args.get(from) {
        None => Ok(()),
        Some(w) if w.text == "no-warn" => {
            cx.no_warn.set(true);
            cx.no_more(from + 1)
        }
        Some(w) => perr(w.pos, format!("unexpected argument '{}'", w.text)),
    }
}

/// `expect-proxy layer4`.
pub(super) fn expect_proxy(cx: &Cx) -> PResult<Action> {
    let w = cx.arg(0, "layer4")?;
    if w.text != "layer4" {
        return perr(w.pos, format!("unsupported '{}', expected layer4", w.text));
    }
    cx.no_more(1)?;
    Ok(Action::ExpectProxy)
}
