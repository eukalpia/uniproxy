//! The `sc-*` actions in the rule loop: a stick action is handed to the context at once, and the
//! value of `sc-add-gpc` or `sc-set-gpt` is read from its sample.

use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::Ctx;
use uniproxy_acl::sample::Sample;
use crate::edits::StickOp;
use crate::rule::Value;

/// Hands a stick action to the context at once, so later rules see its effect.
pub(super) fn apply_stick(ctx: &dyn Ctx, op: &StickOp) {
    use uniproxy_acl::ctx::StickRequest as R;
    let req = match op {
        StickOp::Track { counter, table, key } => R::Track { counter: *counter, table: table.as_deref(), key },
        StickOp::IncGpc { counter, index } => R::IncGpc { counter: *counter, index: *index },
        StickOp::IncGpcLegacy { counter, gpc } => R::IncGpc { counter: *counter, index: *gpc },
        StickOp::AddGpc { counter, index, value } => R::AddGpc { counter: *counter, index: *index, value: *value },
        StickOp::SetGpt { counter, index, value } => R::SetGpt { counter: *counter, index: *index, value: *value },
    };
    ctx.stick(req);
}

/// A `sc-add-gpc` / `sc-set-gpt` value: `Ok(Some)` for a value in `u32`, `Ok(None)` when the
/// sample is missing or out of range (the action then does nothing, as HAProxy's does), and
/// `Err` when the sample may still change.
pub(super) fn stick_value(value: &Value, view: &dyn Ctx, scratch: &mut Scratch) -> Result<Option<u32>, ()> {
    match value {
        Value::Const(v) => Ok(Some(*v)),
        Value::Expr(expr) => {
            let (s, changing) = expr.eval_with_change(view, scratch);
            if changing {
                return Err(());
            }
            Ok(match s {
                Some(Sample::Int(i)) => u32::try_from(i).ok(),
                Some(Sample::Bool(b)) => Some(u32::from(b)),
                _ => None,
            })
        }
    }
}
