//! `set-bandwidth-limit`: the rate and the key for this stream.

use std::time::Duration;

use uniproxy_acl::cond::Expr;
use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::Ctx;
use uniproxy_acl::sample::Sample;

use crate::edits::Bandwidth;
use crate::logfmt::put_sample;
use crate::rule::{BandwidthArg, SizeArg, TimeArg};

/// A value that depends on bytes that are still to come.
pub(super) struct Unsettled;

/// What the rule asks for. `None`: there is no key, and then the rule does nothing, as in HAProxy.
///
/// An expression without a usable value leaves the limit as it is configured.
pub(super) fn bandwidth_of(arg: &BandwidthArg, view: &dyn Ctx, scratch: &mut Scratch) -> Result<Option<Bandwidth>, Unsettled> {
    let mut key = Vec::new();
    if let Some(per) = &arg.per {
        let Some(sample) = settled(per, view, scratch)? else { return Ok(None) };
        put_sample(&mut key, sample, false);
    }
    let bytes = match &arg.bytes {
        None => None,
        Some(SizeArg::Const(n)) => Some(*n),
        Some(SizeArg::Expr(expr)) => positive(settled(expr, view, scratch)?),
    };
    let period = match &arg.period {
        None => None,
        Some(TimeArg::Const(time)) => Some(*time),
        Some(TimeArg::Expr(expr)) => positive(settled(expr, view, scratch)?).map(Duration::from_millis),
    };
    Ok(Some(Bandwidth { limit: arg.limit.clone(), rate: arg.limit.rate().or(bytes, period), key }))
}

fn settled<'a>(expr: &'a Expr, view: &'a dyn Ctx, scratch: &'a mut Scratch) -> Result<Option<Sample<'a>>, Unsettled> {
    match expr.eval_with_change(view, scratch) {
        (_, true) => Err(Unsettled),
        (sample, false) => Ok(sample),
    }
}

fn positive(sample: Option<Sample<'_>>) -> Option<u64> {
    match sample {
        Some(Sample::Int(n)) if n > 0 => u64::try_from(n).ok(),
        _ => None,
    }
}
