//! The `sc-*` actions in the rule loop: a stick action is handed to the context at once, and the
//! value of `sc-add-gpc` or `sc-set-gpt` is read from its sample.

use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::Ctx;
use uniproxy_acl::sample::Sample;
use crate::edits::StickOp;
use crate::rule::Value;

/// Hands a stick action to the context at once, so later rules see its effect. The response
/// status, when the rule runs after the response, is what HAProxy counts 4xx and 5xx by.
pub(super) fn apply_stick(ctx: &dyn Ctx, op: &StickOp) {
    use uniproxy_acl::ctx::StickRequest as R;
    // The rule runs again when the answer it asked for is here.
    if ctx.undecided() {
        return;
    }
    let Some(tables) = ctx.stick_tables() else { return };
    let req = match op {
        StickOp::Track { counter, table, key } => {
            R::Track { counter: *counter, table: table.as_deref(), key, status: ctx.status() }
        }
        StickOp::IncGpc { counter, index } => R::IncGpc { counter: *counter, index: *index },
        StickOp::IncGpcLegacy { counter, gpc } => R::IncGpc { counter: *counter, index: *gpc },
        StickOp::AddGpc { counter, index, value } => R::AddGpc { counter: *counter, index: *index, value: *value },
        StickOp::SetGpt { counter, index, value } => R::SetGpt { counter: *counter, index: *index, value: *value },
    };
    tables.act(req);
}

/// A `sc-add-gpc` / `sc-set-gpt` value: `Ok(Some)` with the value, `Ok(None)` when the sample is
/// missing or not an integer (the action then does nothing, as HAProxy's does), and `Err` when the
/// sample may still change.
pub(super) fn stick_value(value: &Value, view: &dyn Ctx, scratch: &mut Scratch) -> Result<Option<u32>, ()> {
    match value {
        Value::Const(v) => Ok(Some(*v)),
        Value::Expr(expr) => {
            let (s, changing) = expr.eval_with_change(view, scratch);
            if changing {
                return Err(());
            }
            // HAProxy casts the integer to `unsigned int`: the low 32 bits, so -1 is u32::MAX.
            Ok(match s {
                Some(Sample::Int(i)) => Some(i as u32),
                Some(Sample::Bool(b)) => Some(u32::from(b)),
                _ => None,
            })
        }
    }
}
