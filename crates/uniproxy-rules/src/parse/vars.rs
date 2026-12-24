//! The `set-var` and `set-var-fmt` actions: the variable name and its `<cond>` list.

use uniproxy_acl::conv::is_var_name;
use crate::rule::{Action, Phase};
use crate::vars::VarCond;
use super::{Cx, PResult, perr};

pub(super) fn var_name(cx: &Cx) -> PResult<String> {
    let inner = cx.inner()?;
    let name = inner.split(',').next().unwrap_or("");
    if !is_var_name(name) {
        return perr(cx.kw_pos, format!("invalid variable name '{name}'"));
    }
    if !scope_allowed(name, cx.phase) {
        return perr(cx.kw_pos, scope_message(name, cx.phase));
    }
    Ok(name.to_owned())
}

/// Whether a rule of `phase` may write the variable `name`. The connection and session phases
/// run before a stream exists, so only `proc` and `sess` have a place there (vars.c keeps
/// `txn`, `req` and `res` in the stream).
pub(super) fn scope_allowed(name: &str, phase: Phase) -> bool {
    let scope = name.split('.').next().unwrap_or("");
    match phase {
        Phase::QuicInitial => scope == "proc",
        Phase::TcpRequestConnection | Phase::TcpRequestSession => matches!(scope, "proc" | "sess"),
        _ => true,
    }
}

pub(super) fn scope_message(name: &str, phase: Phase) -> String {
    let exist = if phase == Phase::QuicInitial { "only proc. exists before a connection" } else { "only proc. and sess. exist before a stream" };
    format!("variable '{name}' cannot be set in {}: {exist}", phase.keyword())
}

fn var_conds(cx: &Cx) -> PResult<Vec<VarCond>> {
    let inner = cx.inner()?;
    let named = |c| VarCond::named(c).map_or_else(|| perr(cx.kw_pos, format!("unknown set-var condition '{c}'")), Ok);
    inner.split(',').skip(1).map(named).collect()
}

pub(super) fn set_var(cx: &Cx) -> PResult<Action> {
    let name = var_name(cx)?;
    let conds = var_conds(cx)?;
    let expr = cx.expr(cx.arg(0, "<expr>")?)?;
    cx.no_more(1)?;
    Ok(Action::SetVar { name, conds, expr })
}

pub(super) fn set_var_fmt(cx: &Cx) -> PResult<Action> {
    let name = var_name(cx)?;
    let conds = var_conds(cx)?;
    let fmt = cx.fmt(cx.arg(0, "<fmt>")?, false)?;
    cx.no_more(1)?;
    Ok(Action::SetVarFmt { name, conds, fmt })
}
