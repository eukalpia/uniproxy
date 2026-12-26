//! The stick-table actions: `track-sc<N>` and the `sc-*` actions, with their counter ids and
//! values.

use uniproxy_acl::cond::ParseError;
use crate::rule::{Action, StickAction, Value};
use super::{Cx, PResult, perr};

/// The counter of a `track-sc<N>`: 0 to 99, as many as `tune.stick-counters` of HAProxy allows.
pub(super) fn tracked_by(name: &str) -> Option<u8> {
    let digits = name.strip_prefix("track-sc")?;
    let plain = !digits.is_empty() && digits.len() <= 2 && digits.bytes().all(|b| b.is_ascii_digit()) && (digits == "0" || !digits.starts_with('0'));
    digits.parse().ok().filter(|_| plain)
}

/// `track-sc<N> <key> [table <table>]`.
pub(super) fn track(cx: &Cx, counter: u8) -> PResult<Action> {
    let expr = cx.expr(cx.arg(0, "<key>")?)?;
    let mut table = None;
    if let Some(w) = cx.args.get(1) {
        if w.text != "table" {
            return perr(w.pos, format!("unexpected argument '{}'", w.text));
        }
        table = Some(cx.arg(2, "<table>")?.text.clone());
        cx.no_more(3)?;
    }
    if let Err(m) = cx.acls.check_table(table.as_deref()) {
        return perr(cx.kw_pos, format!("{}: {m}", cx.name));
    }
    Ok(Action::Track {
        counter,
        table,
        expr,
    })
}

pub(super) fn stick(counter: u8, op: StickAction) -> Action {
    Action::Stick { counter, op }
}

/// A number of `0..=max`, from the parentheses of `sc-*0(<sc-id>)`-style keywords.
fn bounded_id(cx: &Cx, text: &str, max: u32, what: &str) -> PResult<u8> {
    match text.parse::<u32>() {
        Ok(v) if v <= max => Ok(v as u8),
        _ => perr(cx.kw_pos, format!("{what}, got '{text}'")),
    }
}

pub(super) fn stick_id(cx: &Cx) -> PResult<u8> {
    let inner = cx.inner()?;
    bounded_id(cx, inner, 99, "the stick-counter id must be 0..99")
}

/// `(<idx>,<sc-id>)` of `sc-inc-gpc`, `sc-add-gpc` and `sc-set-gpt`. Returns `(index, counter)`.
pub(super) fn stick_ids(cx: &Cx) -> PResult<(u8, u8)> {
    let inner = cx.inner()?;
    let Some((index, counter)) = inner.split_once(',') else {
        return perr(cx.kw_pos, format!("'{}' needs (<idx>,<sc-id>)", cx.name));
    };
    let index = bounded_id(cx, index, 99, "the gpc index must be 0..99")?;
    let counter = bounded_id(cx, counter, 99, "the stick-counter id must be 0..99")?;
    Ok((index, counter))
}

/// The `<int> | <expr>` value of `sc-add-gpc` and `sc-set-gpt`.
pub(super) fn stick_value(cx: &Cx) -> PResult<Value> {
    let w = cx.arg(0, "<int> or <expr>")?;
    let value = if !w.text.is_empty() && w.text.bytes().all(|b| b.is_ascii_digit()) {
        let v = w.text.parse::<u32>().map_err(|_| ParseError {
            pos: w.pos,
            message: "the value must be an unsigned 32-bit integer".into(),
        })?;
        Value::Const(v)
    } else {
        Value::Expr(cx.expr(w)?)
    };
    cx.no_more(1)?;
    Ok(value)
}
