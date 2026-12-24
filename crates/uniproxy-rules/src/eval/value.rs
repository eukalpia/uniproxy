//! What the expressions of actions give, in the type that the action needs. As in HAProxy a sample
//! is converted to it, and an action without a usable value does nothing.

use std::net::IpAddr;

use uniproxy_acl::cast::cast;
use uniproxy_acl::cond::Expr;
use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::Ctx;
use uniproxy_acl::sample::{Kind, Sample};

use crate::rule::Value;

/// A value that depends on bytes that are still to come.
#[derive(Debug)]
pub(super) struct Unsettled;

pub(super) fn settled<'a>(expr: &'a Expr, view: &'a dyn Ctx, scratch: &'a mut Scratch) -> Result<Option<Sample<'a>>, Unsettled> {
    match expr.eval_with_change(view, scratch) {
        (_, true) => Err(Unsettled),
        (sample, false) => Ok(sample),
    }
}

pub(super) fn number(expr: &Expr, view: &dyn Ctx, scratch: &mut Scratch) -> Result<Option<i64>, Unsettled> {
    Ok(match settled(expr, view, scratch)?.and_then(|s| cast(s, Kind::Int)) {
        Some(Sample::Int(n)) => Some(n),
        _ => None,
    })
}

/// The number of a rule: the low 32 bits of what an expression gives, so -1 is `u32::MAX`.
pub(super) fn low_bits(value: &Value, view: &dyn Ctx, scratch: &mut Scratch) -> Result<Option<u32>, Unsettled> {
    match value {
        Value::Const(n) => Ok(Some(*n)),
        Value::Expr(expr) => Ok(number(expr, view, scratch)?.map(|n| n as u32)),
    }
}

pub(super) fn address(expr: &Expr, view: &dyn Ctx, scratch: &mut Scratch) -> Result<Option<IpAddr>, Unsettled> {
    Ok(match settled(expr, view, scratch)?.and_then(|s| cast(s, Kind::Ip)) {
        Some(Sample::Ip(ip)) => Some(ip),
        _ => None,
    })
}
