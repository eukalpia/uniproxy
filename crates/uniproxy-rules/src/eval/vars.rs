//! Whether a rule may set a variable.

use uniproxy_acl::ctx::Ctx;
use uniproxy_acl::sample::Sample;
use crate::edits::Edits;
use crate::vars::VarCond;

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
    conds.iter().all(|c| c.holds(name, existed, current.as_ref(), new))
}
