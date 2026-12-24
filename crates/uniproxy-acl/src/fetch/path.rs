//! What the system knows of the way to the client and to the server (`TCP_INFO`), 7.3.3. Each
//! evaluation asks the system again.

use crate::ctx::Ctx;
use crate::fact::{Fact, Path};
use crate::sample::{Arg, Sample};

/// A time, in milliseconds, or in microseconds with the argument `us`.
fn time<'c>(ctx: &'c dyn Ctx, of: Fact, args: &[Arg]) -> Option<Sample<'c>> {
    let Sample::Int(us) = ctx.fact(of)? else { return None };
    let in_us = matches!(args.first(), Some(Arg::Str(unit)) if unit == "us");
    Some(Sample::Int(if in_us { us } else { (us + 500) / 1000 }))
}

pub(super) fn fc_rtt<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    time(ctx, Fact::ClientPath(Path::Rtt), args)
}

pub(super) fn fc_rttvar<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    time(ctx, Fact::ClientPath(Path::RttVar), args)
}

pub(super) fn bc_rtt<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    time(ctx, Fact::ServerPath(Path::Rtt), args)
}

pub(super) fn bc_rttvar<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    time(ctx, Fact::ServerPath(Path::RttVar), args)
}

pub(super) fn fc_unacked<'c>(ctx: &'c dyn Ctx, _: &[Arg]) -> Option<Sample<'c>> {
    ctx.fact(Fact::ClientPath(Path::Unacked))
}

pub(super) fn fc_sacked<'c>(ctx: &'c dyn Ctx, _: &[Arg]) -> Option<Sample<'c>> {
    ctx.fact(Fact::ClientPath(Path::Sacked))
}

pub(super) fn fc_lost<'c>(ctx: &'c dyn Ctx, _: &[Arg]) -> Option<Sample<'c>> {
    ctx.fact(Fact::ClientPath(Path::Lost))
}

pub(super) fn fc_retrans<'c>(ctx: &'c dyn Ctx, _: &[Arg]) -> Option<Sample<'c>> {
    ctx.fact(Fact::ClientPath(Path::Retrans))
}

pub(super) fn fc_fackets<'c>(ctx: &'c dyn Ctx, _: &[Arg]) -> Option<Sample<'c>> {
    ctx.fact(Fact::ClientPath(Path::Fackets))
}

pub(super) fn fc_reordering<'c>(ctx: &'c dyn Ctx, _: &[Arg]) -> Option<Sample<'c>> {
    ctx.fact(Fact::ClientPath(Path::Reordering))
}

pub(super) fn fc_saved_syn<'c>(ctx: &'c dyn Ctx, _: &[Arg]) -> Option<Sample<'c>> {
    ctx.fact(Fact::ClientSyn)
}
