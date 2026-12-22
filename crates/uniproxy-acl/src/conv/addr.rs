//! Address converters: `host_only`, `port_only` and `ipmask`.

use super::{Data, PrepEnv, Prepared, Scratch, bytes_of, int_out, str_out};

use crate::cast::cast;
use crate::ctx::Ctx;
use crate::sample::{Arg, Kind, Sample};

// ---------------------------------------------------------------------------------------------
// Host headers.
// ---------------------------------------------------------------------------------------------

/// Splits a Host header value into (host, port). Brackets are kept on IPv6 literals.
fn split_host(v: &[u8]) -> (&[u8], Option<&[u8]>) {
    if v.first() == Some(&b'[') {
        if let Some(close) = v.iter().position(|&c| c == b']') {
            let host = &v[..=close];
            return match v.get(close + 1) {
                Some(b':') => (host, Some(&v[close + 2..])),
                _ => (host, None),
            };
        }
        return (v, None);
    }
    let colons = v.iter().filter(|&&c| c == b':').count();
    match colons {
        1 => {
            let i = v.iter().position(|&c| c == b':').unwrap_or(0);
            (&v[..i], Some(&v[i + 1..]))
        }
        _ => (v, None),
    }
}

pub(super) fn c_host_only<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let b = bytes_of(s)?;
    let (host, _) = split_host(&b);
    str_out(host.to_ascii_lowercase())
}

pub(super) fn c_port_only<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let b = bytes_of(s)?;
    let (_, port) = split_host(&b);
    match port {
        None => int_out(0),
        Some(p) => {
            let v: u16 = std::str::from_utf8(p).ok()?.parse().ok()?;
            int_out(i64::from(v))
        }
    }
}

// ---------------------------------------------------------------------------------------------
// IP masks.
// ---------------------------------------------------------------------------------------------

/// A mask given in CIDR form (`24`) or as an address (`255.255.255.0`, `ffff:ffff::`).
fn parse_mask_v4(arg: &Arg) -> Option<u32> {
    match arg {
        Arg::Int(p) => {
            let p = u32::try_from(*p).ok().filter(|p| *p <= 32)?;
            Some(u32::MAX.checked_shl(32 - p).unwrap_or(0))
        }
        Arg::Str(s) => s.parse::<std::net::Ipv4Addr>().ok().map(u32::from),
        Arg::Net(..) => None,
    }
}

fn parse_mask_v6(arg: &Arg) -> Option<u128> {
    match arg {
        Arg::Int(p) => {
            let p = u32::try_from(*p).ok().filter(|p| *p <= 128)?;
            Some(u128::MAX.checked_shl(128 - p).unwrap_or(0))
        }
        Arg::Str(s) => s.parse::<std::net::Ipv6Addr>().ok().map(u128::from),
        Arg::Net(..) => None,
    }
}

pub(super) fn prep_ipmask(args: &[Arg], _: &PrepEnv) -> Result<Data, String> {
    let v4 = match args.first() {
        Some(a) => Some(parse_mask_v4(a).ok_or("mask4 must be a dotted mask or a prefix 0-32")?),
        None => None,
    };
    let v6 = match args.get(1) {
        Some(a) => Some(parse_mask_v6(a).ok_or("mask6 must be a quadruplet or a prefix 0-128")?),
        None => None,
    };
    Ok(Data::IpMask { v4, v6 })
}

pub(super) fn c_ipmask<'s>(s: Sample<'s>, p: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let Data::IpMask { v4, v6 } = p.data else { return None };
    match cast(s, Kind::Ip)? {
        Sample::Ip(std::net::IpAddr::V4(a)) => {
            let m = v4?;
            Some(Sample::Ip(std::net::IpAddr::V4((u32::from(a) & m).into())))
        }
        Sample::Ip(std::net::IpAddr::V6(a)) => {
            let m = v6?;
            Some(Sample::Ip(std::net::IpAddr::V6((u128::from(a) & m).into())))
        }
        _ => None,
    }
}
