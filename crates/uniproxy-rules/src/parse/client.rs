//! Actions on the connection of the client: `set-src`, `set-src-port`, `set-dst`, `set-dst-port`,
//! `set-fc-mark`, `set-fc-tos`, and `set-mark` and `set-tos`, the older names of these two; and
//! `set-bc-mark` and `set-bc-tos` for the connection to the server.

use uniproxy_acl::cond::Word;

use super::{Cx, PResult, perr};
use crate::edits::{End, Peer};
use crate::rule::{Action, ClientAction, Value};

pub(super) fn address(cx: &Cx, end: End) -> PResult<Action> {
    let expr = cx.expr(cx.arg(0, "<expr>")?)?;
    cx.no_more(1)?;
    Ok(Action::Client(ClientAction::Address(end, expr)))
}

pub(super) fn port(cx: &Cx, end: End) -> PResult<Action> {
    let expr = cx.expr(cx.arg(0, "<expr>")?)?;
    cx.no_more(1)?;
    Ok(Action::Client(ClientAction::Port(end, expr)))
}

pub(super) fn mark(cx: &Cx, to: Peer) -> PResult<Action> {
    if !cfg!(any(target_os = "linux", target_os = "freebsd")) {
        return perr(cx.kw_pos, format!("'{}': this system has no marks on packets", cx.name));
    }
    Ok(Action::Client(ClientAction::Mark(to, value(cx, u32::MAX)?)))
}

pub(super) fn tos(cx: &Cx, to: Peer) -> PResult<Action> {
    Ok(Action::Client(ClientAction::Tos(to, value(cx, u8::MAX.into())?)))
}

/// `<number> | <expr>`.
fn value(cx: &Cx, most: u32) -> PResult<Value> {
    let w = cx.arg(0, "<number> or <expr>")?;
    cx.no_more(1)?;
    match constant(w) {
        Some(Some(n)) if n <= most => Ok(Value::Const(n)),
        Some(_) => perr(w.pos, format!("'{}' must be a number from 0 to {most}", w.text)),
        None => Ok(Value::Expr(cx.expr(w)?)),
    }
}

/// A number as C writes it: 32, 0x20, 040. `Some(None)`: one that cannot be. `None`: no number.
fn constant(w: &Word) -> Option<Option<u32>> {
    let text = w.text.as_str();
    if !text.starts_with(|c: char| c.is_ascii_digit()) {
        return None;
    }
    let (digits, radix) = match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(hex) => (hex, 16),
        None if text.len() > 1 && text.starts_with('0') => (&text[1..], 8),
        None => (text, 10),
    };
    // (`from_str_radix` would take a sign.)
    Some(digits.bytes().all(|b| b.is_ascii_hexdigit()).then(|| u32::from_str_radix(digits, radix).ok()).flatten())
}
