//! Process-level facts (7.3.2): `proc`, `tgroup`, `hostname`, `uptime`, `stopping`, and the
//! build and priority constants.

use std::borrow::Cow;
use std::sync::OnceLock;
use std::time::Instant;

use crate::ctx::Ctx;
use crate::fact::Fact;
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

/// Identifiers of the processes, as HAProxy keeps them: the worker's (`worker-id` or a UUID made at
/// boot) and the master's, which only a master-worker run has.
static WORKER_ID: OnceLock<String> = OnceLock::new();
static MASTER_ID: OnceLock<String> = OnceLock::new();

/// Sets what `worker_id` gives. The first call counts.
pub fn set_worker_id(id: String) {
    let _ = WORKER_ID.set(id);
}

/// Sets what `master_id` gives. The first call counts.
pub fn set_master_id(id: String) {
    let _ = MASTER_ID.set(id);
}

/// The identifier of the master, if there is one, and that of the worker.
pub fn process_ids() -> [Option<&'static str>; 2] {
    [&MASTER_ID, &WORKER_ID].map(|id| id.get().map(String::as_str))
}

/// `worker_id`: nothing before it is set.
pub(super) fn worker_id<'c>(_ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    Some(Sample::Str(Cow::Borrowed(WORKER_ID.get()?.as_bytes())))
}

/// `master_id`: nothing when the process has no master.
pub(super) fn master_id<'c>(_ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    Some(Sample::Str(Cow::Borrowed(MASTER_ID.get()?.as_bytes())))
}

/// `prio_class`, `prio_offset`: what `set-priority-class` and `set-priority-offset` have set, and 0
/// before that.
pub(super) fn prio_class<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    ctx.fact(Fact::PriorityClass).or(Some(Sample::Int(0)))
}

pub(super) fn prio_offset<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    ctx.fact(Fact::PriorityOffset).or(Some(Sample::Int(0)))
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
