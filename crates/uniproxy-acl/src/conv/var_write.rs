//! `set-var` and `unset-var` as converters: the sample is stored in a variable and passed on. Only
//! a rule can have them (see [`super::Effect`]).

use std::sync::Arc;

use super::{Data, PrepEnv, Prepared, Scratch};
use crate::ctx::Ctx;
use crate::sample::Sample;
use crate::var_cond::VarCond;

/// Preparation of `set-var(<name>[,<cond>...])`: the name, and the conditions that must hold.
pub(super) fn prep_set_var(args: &[crate::sample::Arg], _: &PrepEnv) -> Result<Data, String> {
    let name = text_arg(args, 0)?;
    let mut conds = Vec::new();
    for i in 1..args.len() {
        let c = text_arg(args, i)?;
        conds.push(VarCond::named(&c).ok_or_else(|| format!("unknown set-var condition '{c}'"))?);
    }
    Ok(Data::VarWrite { name: Arc::from(name), conds })
}

/// Preparation of `unset-var(<name>)`.
pub(super) fn prep_unset_var(args: &[crate::sample::Arg], _: &PrepEnv) -> Result<Data, String> {
    Ok(Data::VarWrite { name: Arc::from(text_arg(args, 0)?), conds: Vec::new() })
}

fn text_arg(args: &[crate::sample::Arg], i: usize) -> Result<String, String> {
    match args.get(i) {
        Some(crate::sample::Arg::Str(s)) if !s.is_empty() => Ok(s.clone()),
        _ => Err("expects a variable name".into()),
    }
}

/// `set-var`: stores the sample when the conditions hold; the sample is passed on either way.
pub(super) fn c_set_var<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let Data::VarWrite { name, conds } = &p.data else { return None };
    if conds.is_empty() || VarCond::all_hold(conds, name, &s, c) {
        c.write_var(name, Some(s.clone().into_owned()));
    }
    Some(s)
}

/// `unset-var`: removes the variable; the sample is passed on.
pub(super) fn c_unset_var<'s>(s: Sample<'s>, p: &Prepared, c: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let Data::VarWrite { name, .. } = &p.data else { return None };
    c.write_var(name, None);
    Some(s)
}
