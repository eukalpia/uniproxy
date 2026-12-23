//! The timers of configuration.txt 8.4 (`req.timer.hdr`, `fc.timer.total`, ...), the dates
//! they count from, and the number of the request. One that has not been measured yet has no value; those that end with the
//! request or the connection say how long it has been so far.

use std::time::Duration;

use crate::ctx::{Ctx, Timers};
use crate::sample::{Arg, Sample};

fn timer<'c>(ctx: &'c dyn Ctx, which: fn(&Timers) -> Option<i64>) -> Option<Sample<'c>> {
    which(&ctx.timers()?).map(Sample::Int)
}

pub(super) fn handshake<'c>(ctx: &'c dyn Ctx, _: &[Arg]) -> Option<Sample<'c>> {
    timer(ctx, |t| t.handshake)
}

pub(super) fn idle<'c>(ctx: &'c dyn Ctx, _: &[Arg]) -> Option<Sample<'c>> {
    timer(ctx, |t| t.idle)
}

pub(super) fn header<'c>(ctx: &'c dyn Ctx, _: &[Arg]) -> Option<Sample<'c>> {
    timer(ctx, |t| t.header)
}

pub(super) fn request<'c>(ctx: &'c dyn Ctx, _: &[Arg]) -> Option<Sample<'c>> {
    timer(ctx, Timers::request)
}

pub(super) fn queue<'c>(ctx: &'c dyn Ctx, _: &[Arg]) -> Option<Sample<'c>> {
    timer(ctx, |t| t.queue)
}

pub(super) fn connect<'c>(ctx: &'c dyn Ctx, _: &[Arg]) -> Option<Sample<'c>> {
    timer(ctx, |t| t.connect)
}

pub(super) fn response<'c>(ctx: &'c dyn Ctx, _: &[Arg]) -> Option<Sample<'c>> {
    timer(ctx, |t| t.response)
}

pub(super) fn data<'c>(ctx: &'c dyn Ctx, _: &[Arg]) -> Option<Sample<'c>> {
    timer(ctx, |t| t.data)
}

pub(super) fn active<'c>(ctx: &'c dyn Ctx, _: &[Arg]) -> Option<Sample<'c>> {
    timer(ctx, |t| t.active)
}

pub(super) fn user<'c>(ctx: &'c dyn Ctx, _: &[Arg]) -> Option<Sample<'c>> {
    timer(ctx, Timers::user)
}

pub(super) fn total<'c>(ctx: &'c dyn Ctx, _: &[Arg]) -> Option<Sample<'c>> {
    timer(ctx, |t| t.total)
}

/// `accept_date([unit])`
pub(super) fn accept_date<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    in_unit(ctx.timers()?.accepted, args.first())
}

/// `request_date([unit])`: when the first byte of the request came.
pub(super) fn request_date<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    in_unit(ctx.timers()?.requested(), args.first())
}

/// `txn.id32`: the number of the request, as far as 32 bits go.
pub(super) fn id32<'c>(ctx: &'c dyn Ctx, _: &[Arg]) -> Option<Sample<'c>> {
    ctx.request_number().map(|n| Sample::Int(i64::from(n as u32)))
}

/// Unix time in `s` (the default), `ms` or `us`.
pub(super) fn in_unit<'c>(at: Duration, unit: Option<&Arg>) -> Option<Sample<'c>> {
    let n = match unit {
        None => u128::from(at.as_secs()),
        Some(Arg::Str(u)) => match u.as_str() {
            "s" => u128::from(at.as_secs()),
            "ms" => at.as_millis(),
            "us" => at.as_micros(),
            _ => return None,
        },
        Some(_) => return None,
    };
    i64::try_from(n).ok().map(Sample::Int)
}
