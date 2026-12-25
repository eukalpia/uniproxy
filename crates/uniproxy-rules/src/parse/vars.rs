//! The `set-var` and `set-var-fmt` actions: the variable name and its `<cond>` list.

use uniproxy_acl::conv::is_var_name;
use uniproxy_acl::cond::ParseError;
use uniproxy_acl::lists::Columns;
use crate::rule::{Action, MapValue, Phase};
use crate::vars::{VarCond, from_map_max};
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

/// `set-vars-from-map(<scope>,<map-file>[,<type>])`. The file is opened now, as a map is, so a
/// file with one column is an error at the place of the rule.
pub(super) fn set_vars_from_map(cx: &Cx) -> PResult<Action> {
    let inner = cx.inner()?;
    let mut parts = inner.split(',');
    let scope = match parts.next().unwrap_or("") {
        "sess" => "sess",
        "txn" => "txn",
        "req" => "req",
        "res" => "res",
        "check" => "check",
        other => return perr(cx.kw_pos, format!("invalid scope '{other}', must be one of: sess, txn, req, res, check")),
    };
    if !scope_allowed(&format!("{scope}.x"), cx.phase) {
        return perr(cx.kw_pos, scope_message(&format!("{scope}.x"), cx.phase));
    }
    let file = parts.next().unwrap_or("");
    if file.is_empty() {
        return perr(cx.kw_pos, "set-vars-from-map needs a map file after the scope");
    }
    let kind = match parts.next() {
        None | Some("str") => MapValue::Str,
        Some("int") => MapValue::Int,
        Some("bool") => MapValue::Bool,
        Some(other) => return perr(cx.kw_pos, format!("unknown value type '{other}', must be str, int or bool")),
    };
    if parts.next().is_some() {
        return perr(cx.kw_pos, "set-vars-from-map takes a scope, a map file and an optional type");
    }
    let list = cx
        .acls
        .open_list(file, Columns::KeyAndValue)
        .map_err(|message| ParseError { pos: cx.kw_pos, message })?;
    // A file that has a line without a value is a one-column file to HAProxy, which refuses it.
    if let Some((entries, _)) = list.page(None, 0, usize::MAX)
        && entries.iter().any(|(_, e)| e.value.is_empty())
    {
        return perr(cx.kw_pos, format!("the map file '{file}' has a line without a value: set-vars-from-map needs a two-column (key/value) file"));
    }
    cx.no_more(0)?;
    Ok(Action::SetVarsFromMap { scope, list, kind, max: from_map_max() })
}

pub(super) fn set_var_fmt(cx: &Cx) -> PResult<Action> {
    let name = var_name(cx)?;
    let conds = var_conds(cx)?;
    let fmt = cx.fmt(cx.arg(0, "<fmt>")?, false)?;
    cx.no_more(1)?;
    Ok(Action::SetVarFmt { name, conds, fmt })
}
