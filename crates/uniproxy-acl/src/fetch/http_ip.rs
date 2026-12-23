//! Address fetches (7.3.6): `hdr_ip` and its `req.`, `res.` and `shdr_ip` forms, and the
//! binary `base32+src` and `url32+src`, which end in the client address.
//!
//! The header parser follows `smp_fetch_hdr_ip` in HAProxy: an IPv4 address, optionally with
//! `:port` (the port is dropped), or an IPv6 address, bracketed or not. Anything else is not an
//! address and does not match.

use std::borrow::Cow;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::ctx::Ctx;
use crate::sample::{Arg, Sample};

use super::http;
use super::parse::{Dir, nth_part, parts};

/// The address in one header value (comma parts are already split and trimmed).
pub(super) fn header_ip(value: &[u8]) -> Option<IpAddr> {
    if let Ok(text) = std::str::from_utf8(value) {
        if let Ok(v4) = text.parse::<Ipv4Addr>() {
            return Some(IpAddr::V4(v4));
        }
        if let Some((host, port)) = text.split_once(':')
            && let Ok(v4) = host.parse::<Ipv4Addr>()
            && valid_port(port)
        {
            return Some(IpAddr::V4(v4));
        }
        if let Some(inner) = text.strip_prefix('[').and_then(|t| t.strip_suffix(']')) {
            return inner.parse::<Ipv6Addr>().ok().map(IpAddr::V6);
        }
        return text.parse::<Ipv6Addr>().ok().map(IpAddr::V6);
    }
    None
}

/// `:port` digits: 1 to 5 decimal digits, at most 65535.
fn valid_port(port: &str) -> bool {
    let digits = port.as_bytes();
    (1..=5).contains(&digits.len())
        && digits.iter().all(u8::is_ascii_digit)
        && port.parse::<u32>().is_ok_and(|p| p <= 65535)
}

/// The selected value of `hdr_ip(name[,occ])`, with `occ` read as for `hdr`.
fn ip_value<'c>(ctx: &'c dyn Ctx, dir: Dir, args: &[Arg]) -> Option<Sample<'c>> {
    let Some(Arg::Str(name)) = args.first() else {
        return None;
    };
    let occ = match args.get(1) {
        None => -1,
        Some(Arg::Int(v)) => *v,
        Some(_) => return None,
    };
    let ip = header_ip(nth_part(ctx, dir, name.as_bytes(), occ)?)?;
    Some(Sample::Ip(ip))
}

/// Every value of the header (ACL form): all comma parts, or only the one `occ` selects.
fn ip_each<'c>(
    ctx: &'c dyn Ctx,
    dir: Dir,
    args: &[Arg],
    f: &mut dyn FnMut(Sample<'c>) -> bool,
) -> bool {
    let Some(Arg::Str(name)) = args.first() else {
        return false;
    };
    if args.len() >= 2 {
        return ip_value(ctx, dir, args).is_some_and(f);
    }
    parts(ctx, dir, Some(name.as_bytes()))
        .filter_map(header_ip)
        .any(|ip| f(Sample::Ip(ip)))
}

pub(super) fn req_hdr_ip<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    ip_value(ctx, Dir::Req, args)
}

pub(super) fn req_hdr_ip_each<'c>(
    ctx: &'c dyn Ctx,
    args: &[Arg],
    f: &mut dyn FnMut(Sample<'c>) -> bool,
) -> bool {
    ip_each(ctx, Dir::Req, args, f)
}

pub(super) fn res_hdr_ip<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    ip_value(ctx, Dir::Res, args)
}

pub(super) fn res_hdr_ip_each<'c>(
    ctx: &'c dyn Ctx,
    args: &[Arg],
    f: &mut dyn FnMut(Sample<'c>) -> bool,
) -> bool {
    ip_each(ctx, Dir::Res, args, f)
}

/// `hash` as four big-endian bytes, then the client address (4 bytes for IPv4, 16 for IPv6).
fn with_client_address(ctx: &dyn Ctx, hash: u32) -> Option<Sample<'static>> {
    let mut out = hash.to_be_bytes().to_vec();
    match ctx.src()?.ip() {
        IpAddr::V4(a) => out.extend_from_slice(&a.octets()),
        IpAddr::V6(a) => out.extend_from_slice(&a.octets()),
    }
    Some(Sample::Bin(Cow::Owned(out)))
}

/// `base32+src`: the `base32` hash followed by the client address.
pub(super) fn base32_src<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    with_client_address(ctx, http::base32_hash(ctx)?)
}

/// `url32+src`: the `url32` hash followed by the client address.
pub(super) fn url32_src<'c>(ctx: &'c dyn Ctx, _args: &[Arg]) -> Option<Sample<'c>> {
    with_client_address(ctx, http::url32_hash(ctx)?)
}
