//! The `set-var` and `set-var-fmt` actions: the variable name and its `<cond>` list.

use uniproxy_acl::conv::is_var_name;
use crate::rule::{Action, VarCond};
use super::{Cx, PResult, perr};

pub(super) fn var_name(cx: &Cx) -> PResult<String> {
    let inner = cx.inner()?;
    let name = inner.split(',').next().unwrap_or("");
    if !is_var_name(name) {
        return perr(cx.kw_pos, format!("invalid variable name '{name}'"));
    }
    Ok(name.to_owned())
}

fn var_conds(cx: &Cx) -> PResult<Vec<VarCond>> {
    let inner = cx.inner()?;
    let mut conds = Vec::new();
    for c in inner.split(',').skip(1) {
        conds.push(match c {
            "ifexists" => VarCond::Exists,
            "ifnotexists" => VarCond::NotExists,
            "ifempty" => VarCond::Empty,
            "ifnotempty" => VarCond::NotEmpty,
            "ifset" => VarCond::Set,
            "ifnotset" => VarCond::NotSet,
            "ifgt" => VarCond::Gt,
            "iflt" => VarCond::Lt,
            other => return perr(cx.kw_pos, format!("unknown set-var condition '{other}'")),
        });
    }
    Ok(conds)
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
