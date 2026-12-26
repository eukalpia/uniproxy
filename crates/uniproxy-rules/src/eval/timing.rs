//! The values of the time actions: `pause` and `set-timeout` read a time, `set-retries` a count,
//! and `pause` and `wait-for-body` stop the evaluation.

use std::time::Duration;

use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::Ctx;
use uniproxy_acl::fact::Fact;
use uniproxy_acl::sample::Sample;

use crate::edits::Suspend;
use crate::rule::{Action, TimeArg, Value};

/// The largest time in ms a timer takes; a larger expression value is cut to it.
const MAX_MS: i64 = i32::MAX as i64;

/// A time: `None` when an expression gives no usable number, and then the action does nothing,
/// as HAProxy's does.
pub(super) fn time_of(arg: &TimeArg, view: &dyn Ctx, scratch: &mut Scratch) -> Option<Duration> {
    match arg {
        TimeArg::Const(d) => Some(*d),
        TimeArg::Expr(expr) => match expr.eval(view, scratch)? {
            Sample::Int(ms) if ms >= 0 => Some(Duration::from_millis(ms.min(MAX_MS) as u64)),
            _ => None,
        },
    }
}

/// A `set-retries` count: `None` when an expression gives a negative or non-number value.
pub(super) fn retries_of(value: &Value, view: &dyn Ctx, scratch: &mut Scratch) -> Option<u32> {
    match value {
        Value::Const(n) => Some(*n),
        Value::Expr(expr) => match expr.eval(view, scratch)? {
            Sample::Int(n) => u32::try_from(n).ok(),
            _ => None,
        },
    }
}

/// Whether `pause`, `wait-for-body` or `wait-for-handshake` stops the evaluation here, and for what. `None` for the
/// other actions, for a `pause` whose time is unusable, and when there is no handshake to wait for.
pub(super) fn suspension_of(action: &Action, view: &dyn Ctx, scratch: &mut Scratch) -> Option<Suspend> {
    match action {
        Action::Pause(arg) => time_of(arg, view, scratch).map(Suspend::Pause),
        Action::WaitForBody { time, enough, no_fail } => Some(Suspend::Body { time: *time, enough: *enough, no_fail: *no_fail }),
        Action::WaitForHandshake => matches!(view.fact(Fact::EarlyData), Some(Sample::Bool(true))).then_some(Suspend::Handshake),
        _ => None,
    }
}
