//! Actions about the connection and the mode: `expect-proxy`, `switch-mode`, `use-service`, and
//! the `no-warn` option that some actions accept.

use crate::edits::Expect;
use crate::rule::Action;
use super::{Cx, PResult, perr};

/// `no-warn` (accepted and ignored), at argument `from` or nothing.
pub(super) fn optional_no_warn(cx: &Cx, from: usize) -> PResult<()> {
    match cx.args.get(from) {
        None => Ok(()),
        Some(w) if w.text == "no-warn" => cx.no_more(from + 1),
        Some(w) => perr(w.pos, format!("unexpected argument '{}'", w.text)),
    }
}

/// `expect-proxy layer4`, `expect-netscaler-cip layer4`.
pub(super) fn expect(cx: &Cx, which: Expect) -> PResult<Action> {
    let w = cx.arg(0, "layer4")?;
    if w.text != "layer4" {
        return perr(w.pos, format!("unsupported '{}', expected layer4", w.text));
    }
    cx.no_more(1)?;
    Ok(Action::Expect(which))
}

/// `switch-mode http [proto <name>]`. Only HTTP upgrades exist.
pub(super) fn switch_mode(cx: &Cx) -> PResult<Action> {
    let w = cx.arg(0, "<mode>")?;
    if w.text != "http" {
        return perr(w.pos, format!("unsupported switch-mode '{}'", w.text));
    }
    let mut proto = None;
    if let Some(p) = cx.args.get(1) {
        if p.text != "proto" {
            return perr(p.pos, format!("unexpected argument '{}'", p.text));
        }
        proto = Some(cx.arg(2, "<name>")?.text.clone());
        cx.no_more(3)?;
    }
    Ok(Action::SwitchMode { proto })
}

/// `use-service <name>`: the built-in services, and Lua services (`lua.<name>`).
pub(super) fn use_service(cx: &Cx) -> PResult<Action> {
    let w = cx.arg(0, "<service-name>")?;
    if w.text != "prometheus-exporter" && !w.text.starts_with("lua.") {
        return perr(w.pos, format!("unknown service '{}'", w.text));
    }
    cx.no_more(1)?;
    Ok(Action::UseService(w.text.clone()))
}
