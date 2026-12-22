//! The `set-var` conditions and the check that a scalar variable value is not empty.

use uniproxy_acl::ctx::Ctx;
use uniproxy_acl::sample::Sample;
use crate::edits::Edits;
use crate::rule::VarCond;

/// Whether a `set-var` value passes its `<cond>` list (configuration.txt 7.3.1 `set-var`).
pub(super) fn var_conds_hold(
    conds: &[VarCond],
    name: &str,
    new: &Sample<'_>,
    view: &dyn Ctx,
    base: &dyn Ctx,
    edits: &Edits,
) -> bool {
    let existed = edits.has_var_entry(name) || base.var(name).is_some();
    let current = view.var(name);
    conds.iter().all(|c| match c {
        VarCond::Exists => existed,
        VarCond::NotExists => !existed,
        VarCond::Set => current.is_some(),
        VarCond::NotSet => current.is_none(),
        VarCond::Empty => is_empty(new),
        VarCond::NotEmpty => !is_empty(new),
        VarCond::Gt => match (current.as_ref(), new) {
            (Some(Sample::Int(cur)), Sample::Int(input)) => cur > input,
            _ => true,
        },
        VarCond::Lt => match (current.as_ref(), new) {
            (Some(Sample::Int(cur)), Sample::Int(input)) => cur < input,
            _ => true,
        },
    })
}

/// Scalars are never empty (7.3.1).
fn is_empty(s: &Sample<'_>) -> bool {
    match s {
        Sample::Str(b) | Sample::Bin(b) => b.is_empty(),
        _ => false,
    }
}
