//! Layer 4 (7.3.3), TLS (7.3.4) and connection/internal counters (7.3.2).
//!
//! Counters are read through [`Ctx::counter`] by HAProxy's fetch name. The optional argument
//! is passed as the counter's argument: a frontend, backend or `backend/server` name. An
//! integer argument makes the fetch fail, because it cannot be a name.

use std::net::IpAddr;

use crate::ctx::Ctx;
use crate::sample::{Arg, Sample};

/// `true` for loopback addresses, including IPv4-mapped IPv6 loopback.
///
/// HAProxy's `src_is_local` / `dst_is_local` ask the kernel whether the address belongs to
/// a local interface. `Ctx` exposes no interface list, so this is an approximation: only
/// loopback counts as local. Every other address is treated as remote.
fn is_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

pub(super) fn src<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    ctx.src().map(|a| Sample::Ip(a.ip()))
}

pub(super) fn src_port<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    ctx.src().map(|a| Sample::Int(i64::from(a.port())))
}

pub(super) fn dst<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    ctx.dst().map(|a| Sample::Ip(a.ip()))
}

pub(super) fn dst_port<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    ctx.dst().map(|a| Sample::Int(i64::from(a.port())))
}

pub(super) fn src_is_local<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    ctx.src().map(|a| Sample::Bool(is_local(a.ip())))
}

pub(super) fn dst_is_local<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    ctx.dst().map(|a| Sample::Bool(is_local(a.ip())))
}

/// `ssl_fc`: true when the front connection is TLS, locally deciphered. Always has a value.
pub(super) fn ssl_fc<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    Some(Sample::Bool(ctx.ssl_fc()))
}

/// `ssl_c_used`: the client presented a certificate (on a TLS connection).
pub(super) fn ssl_c_used<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    ctx.ssl_fc().then(|| Sample::Bool(ctx.ssl_client_cert().is_some()))
}

/// `ssl_c_verify`: 0 when the certificate verified. A certificate that fails verification
/// fails the handshake here (no `crt-ignore-err`), so a TLS connection always reports 0.
pub(super) fn ssl_c_verify<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    ctx.ssl_fc().then_some(Sample::Int(0))
}

/// `ssl_c_der`: the client certificate, DER.
pub(super) fn ssl_c_der<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    ctx.ssl_client_cert().map(|d| Sample::Bin(std::borrow::Cow::Borrowed(d)))
}

pub(super) fn ssl_fc_sni<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    ctx.ssl_sni().map(|s| Sample::Str(s.into()))
}

pub(super) fn ssl_fc_alpn<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    ctx.alpn().map(|s| Sample::Str(s.into()))
}

/// `ssl_fc_has_sni`: false (not a failed sample) when the client sent no SNI.
pub(super) fn ssl_fc_has_sni<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    Some(Sample::Bool(ctx.ssl_sni().is_some()))
}

/// Shared body of the counter fetches. No argument: the Ctx picks the current object.
/// A string argument names the object. Any other argument shape fails.
pub(super) fn counter<'c>(ctx: &'c dyn Ctx, name: &str, args: &[Arg]) -> Option<Sample<'c>> {
    let arg = match args {
        [] => None,
        [Arg::Str(s)] => Some(s.as_str()),
        _ => return None,
    };
    ctx.counter(name, arg).map(Sample::Int)
}

macro_rules! counter_fetches {
    ($($fn_name:ident => $counter:literal),* $(,)?) => {
        $(
            pub(super) fn $fn_name<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
                counter(ctx, $counter, args)
            }
        )*
    };
}

counter_fetches! {
    fe_conn => "fe_conn",
    fe_req_rate => "fe_req_rate",
    fe_sess_rate => "fe_sess_rate",
    be_conn => "be_conn",
    be_conn_free => "be_conn_free",
    be_sess_rate => "be_sess_rate",
    nbsrv => "nbsrv",
    avg_queue => "avg_queue",
    queue => "queue",
    connslots => "connslots",
    srv_conn => "srv_conn",
    srv_conn_free => "srv_conn_free",
    srv_queue => "srv_queue",
    act_conn => "act_conn",
    dst_conn => "dst_conn",
    thread => "thread",
}
