//! Process-level facts (7.3.2): `proc`, `tgroup`, `hostname`, `uptime`, `stopping`, and the
//! build and priority constants.

use std::sync::OnceLock;
use std::time::Instant;

use crate::ctx::Ctx;
use crate::sample::{Arg, Sample};

/// What only the program knows.
#[derive(Debug)]
pub struct Process {
    pub started: Instant,
    /// Whether a graceful shutdown has begun.
    pub stopping: fn() -> bool,
    /// `limits.http2.enabled`
    pub h2: bool,
    /// `listen.http3` is set: HTTP/3 is served.
    pub quic: bool,
}

static PROCESS: OnceLock<Process> = OnceLock::new();

/// Tells about this process, for `uptime`, `stopping`, `h2_enabled` and `quic_enabled`. The first
/// call counts.
pub fn set_process(p: Process) {
    let _ = PROCESS.set(p);
}

/// `proc`: this runs as one process (HAProxy always returns 1).
pub(super) fn proc<'c>(_ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    Some(Sample::Int(1))
}

/// `tgroup`: the thread group of the caller, counted from 0. There is one group.
pub(super) fn tgroup<'c>(_ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    Some(Sample::Int(0))
}

/// `h2_enabled`: whether clients may speak HTTP/2.
pub(super) fn h2_enabled<'c>(_ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    Some(Sample::Bool(PROCESS.get().is_none_or(|p| p.h2)))
}

/// `quic_enabled`: whether clients may speak HTTP/3 (`listen.http3`).
pub(super) fn quic_enabled<'c>(_ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    Some(Sample::Bool(PROCESS.get().is_some_and(|p| p.quic)))
}

/// `prio_class` / `prio_offset`: the rules cannot set a priority (`set-priority-*` is
/// rejected at load), so these keep HAProxy's default of 0.
pub(super) fn prio_class<'c>(_ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    Some(Sample::Int(0))
}

pub(super) fn prio_offset<'c>(_ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    Some(Sample::Int(0))
}

/// `uptime`: whole seconds since the process started.
pub(super) fn uptime<'c>(_ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    let up = PROCESS.get()?.started.elapsed();
    Some(Sample::Int(i64::try_from(up.as_secs()).unwrap_or(i64::MAX)))
}

/// `stopping`: true once a graceful shutdown has begun.
pub(super) fn stopping<'c>(_ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    Some(Sample::Bool(PROCESS.get().is_some_and(|p| (p.stopping)())))
}

/// `hostname`
pub(super) fn hostname<'c>(_ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    Some(Sample::Str(uniproxy_io::hostname()?.as_bytes().into()))
}
