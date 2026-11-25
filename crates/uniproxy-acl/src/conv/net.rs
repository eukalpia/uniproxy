//! Frame, packet and segment converters (configuration.txt 7.3.1: `eth.*`, `ip.*`, `tcp.*`).
//! They read header fields of a binary sample as `src/net_helper.c` does: the input is an
//! Ethernet frame (`eth.*`), an IP packet (`ip.*`) or a TCP segment (`tcp.*`), as returned by
//! `eth.data`, `ip.data` or saved by `fc_saved_syn`. A header too short for the field gives no
//! value. Lengths of headers are read from the sample, never trusted beyond its end.

use std::borrow::Cow;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::{Data, PrepEnv, Prepared, Scratch, bytes_of};
use crate::ctx::Ctx;
use crate::sample::{Arg, Sample};

fn be16(b: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([b[i], b[i + 1]])
}

fn be32(b: &[u8], i: usize) -> u32 {
    u32::from_be_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}

fn int(v: impl Into<i64>) -> Option<Sample<'static>> {
    Some(Sample::Int(v.into()))
}

fn bin(b: &[u8]) -> Option<Sample<'static>> {
    Some(Sample::Bin(Cow::Owned(b.to_vec())))
}

fn ip(addr: IpAddr) -> Option<Sample<'static>> {
    Some(Sample::Ip(addr))
}

// --- Ethernet (eth.*) ---------------------------------------------------------------------------

const VLAN_TPID: u16 = 0x8100;

/// The offset of the EtherType that follows the 802.1Q tags, and that EtherType.
fn eth_type(b: &[u8]) -> Option<(usize, u16)> {
    let mut idx = 12;
    while idx + 2 <= b.len() {
        let t = be16(b, idx);
        if t != VLAN_TPID {
            return Some((idx, t));
        }
        idx += 4;
    }
    None
}

pub(super) fn c_eth_data<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let b = bytes_of(s)?;
    let (idx, _) = eth_type(&b)?;
    bin(&b[idx + 2..])
}

pub(super) fn c_eth_hdr<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let b = bytes_of(s)?;
    let (idx, _) = eth_type(&b)?;
    bin(&b[..idx + 2])
}

pub(super) fn c_eth_dst<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let b = bytes_of(s)?;
    bin(b.get(..6)?)
}

pub(super) fn c_eth_src<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let b = bytes_of(s)?;
    bin(b.get(6..12)?)
}

pub(super) fn c_eth_proto<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let b = bytes_of(s)?;
    let (_, t) = eth_type(&b)?;
    int(t)
}

/// The VLAN ID of the innermost tag, when there is a tag. An untagged frame gives no value.
pub(super) fn c_eth_vlan<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let b = bytes_of(s)?;
    let mut vlan = 0u16;
    let mut idx = 12;
    while idx + 2 <= b.len() {
        if be16(&b, idx) != VLAN_TPID {
            return if vlan != 0 { int(vlan) } else { None };
        }
        if idx + 4 > b.len() {
            break;
        }
        vlan = be16(&b, idx + 2) & 0xfff;
        idx += 4;
    }
    None
}

// --- IP (ip.*) ----------------------------------------------------------------------------------

/// The length of the IP header (IPv4 header length, or IPv6 with its extension headers), or 0
/// when the packet is too short or not IP. The C code uses 0 for the same failures.
fn ip_header_length(b: &[u8]) -> usize {
    match b.first().map(|v| v >> 4) {
        Some(4) => {
            let len = usize::from(b[0] & 0xf) * 4;
            if b.len() < len { 0 } else { len }
        }
        Some(6) => ipv6_walk(b).map_or(0, |(len, _)| len),
        _ => 0,
    }
}

/// Walks the IPv6 extension headers: the length of the header chain and the protocol number
/// that ends it (6 for TCP, 17 for UDP). The walk follows the C code, which stops at 6 or 17.
fn ipv6_walk(b: &[u8]) -> Option<(usize, u8)> {
    if b.len() < 40 {
        return None;
    }
    let mut len = 40usize;
    let mut next = b[6];
    while next != 6 && next != 17 {
        if b.len() < len + 2 {
            return None;
        }
        next = b[len];
        len += usize::from(b[len + 1]) * 8 + 8;
    }
    if b.len() < len {
        return None;
    }
    Some((len, next))
}

pub(super) fn c_ip_data<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let b = bytes_of(s)?;
    let len = ip_header_length(&b);
    if len == 0 {
        return None;
    }
    bin(&b[len..])
}

pub(super) fn c_ip_hdr<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let b = bytes_of(s)?;
    let len = ip_header_length(&b);
    if len == 0 {
        return None;
    }
    bin(&b[..len])
}

pub(super) fn c_ip_df<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let b = bytes_of(s)?;
    match b.first()? >> 4 {
        4 => {
            if b.len() < 7 {
                return None;
            }
            int(i64::from(b[6] & 0x40 != 0))
        }
        // IPv6 does not fragment by default.
        6 => int(1),
        _ => None,
    }
}

pub(super) fn c_ip_dst<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let b = bytes_of(s)?;
    match b.first()? >> 4 {
        4 => {
            let a: [u8; 4] = b.get(16..20)?.try_into().ok()?;
            ip(IpAddr::V4(Ipv4Addr::from(a)))
        }
        6 => {
            let a: [u8; 16] = b.get(24..40)?.try_into().ok()?;
            ip(IpAddr::V6(Ipv6Addr::from(a)))
        }
        _ => None,
    }
}

pub(super) fn c_ip_src<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let b = bytes_of(s)?;
    match b.first()? >> 4 {
        4 => {
            let a: [u8; 4] = b.get(12..16).filter(|_| b.len() >= 20)?.try_into().ok()?;
            ip(IpAddr::V4(Ipv4Addr::from(a)))
        }
        6 => {
            let a: [u8; 16] = b.get(8..24).filter(|_| b.len() >= 40)?.try_into().ok()?;
            ip(IpAddr::V6(Ipv6Addr::from(a)))
        }
        _ => None,
    }
}

pub(super) fn c_ip_proto<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let b = bytes_of(s)?;
    match b.first()? >> 4 {
        4 => {
            if b.len() < 10 {
                return None;
            }
            int(b[9])
        }
        6 => {
            let (_, next) = ipv6_walk(&b)?;
            int(next)
        }
        _ => None,
    }
}

pub(super) fn c_ip_tos<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let b = bytes_of(s)?;
    if b.len() < 2 {
        return None;
    }
    match b[0] >> 4 {
        4 => int(b[1]),
        // The traffic class: the low 8 bits of the first 16 bits shifted right by 4.
        6 => int((be16(&b, 0) >> 4) as u8),
        _ => None,
    }
}

pub(super) fn c_ip_ttl<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let b = bytes_of(s)?;
    match b.first()? >> 4 {
        4 if b.len() >= 20 => int(b[8]),
        6 if b.len() >= 40 => int(b[7]),
        _ => None,
    }
}

pub(super) fn c_ip_ver<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let b = bytes_of(s)?;
    int(b.first()? >> 4)
}

/// `ip.fp([mode])`: an 8-byte fingerprint of invariant IP and TCP header fields (configuration.txt
/// 7.3.1), with the TTL, the TCP option kinds and the source address appended by the mode bits
/// 1, 2 and 4. Follows `ip_fp` in `src/net_helper.c`.
fn ip_fingerprint(b: &[u8], mode: u64) -> Option<Vec<u8>> {
    let ver = b.first()? >> 4;
    let (ipext, iptos, mut pktlen, ipdf, ipttl, ipsrc): (bool, u8, u16, bool, u8, &[u8]) = match ver {
        4 => {
            if b.len() < 20 {
                return None;
            }
            let iplen = usize::from(b[0] & 0xf) * 4;
            if b.len() < iplen {
                return None;
            }
            ((b[0] & 0xf) != 5, b[1], be16(b, 2), b[6] & 0x40 != 0, b[8], &b[12..16])
        }
        6 => {
            if b.len() < 40 {
                return None;
            }
            let next = b[6];
            (
                next != 6 && next != 17,
                (be16(b, 0) >> 4) as u8,
                40u16.wrapping_add(be16(b, 4)),
                true,
                b[7],
                &b[8..24],
            )
        }
        _ => return None,
    };
    // Eight bytes; the optional TTL goes right after them.
    let mut fp = vec![0u8; 8];
    fp[0] = iptos;
    if mode & 1 != 0 {
        fp.push(ipttl);
    }
    // Only two bits of the TTL are kept: <=32, <=64, <=128, <=255.
    let ttl_class = if ipttl > 64 {
        if ipttl > 128 { 3 } else { 2 }
    } else if ipttl > 32 {
        1
    } else {
        0
    };
    let iplen = ip_header_length(b);
    if iplen == 0 || iplen > usize::from(pktlen) {
        return None;
    }
    let seg = &b[iplen..];
    pktlen -= iplen as u16;
    let tcplen = tcp_header_length(seg);
    if tcplen == 0 || tcplen > usize::from(pktlen) {
        return None;
    }
    pktlen -= tcplen as u16;
    let tcpflags = seg[13];
    let tcpwin = be16(seg, 14);
    fp[1] = (u8::from(ver == 6) << 7)
        | (u8::from(ipdf) << 6)
        | (ttl_class << 4)
        | (u8::from(ipext) << 3)
        | (u8::from(pktlen > 0) << 2)
        // CWR and ECE
        | (tcpflags >> 6);
    let mut tcpmss = 0u16;
    let mut tcpws = 0u8;
    let mut opts = 0u8;
    let mut ofs = 20;
    while ofs < tcplen {
        if seg[ofs] == 0 {
            break;
        }
        // NOP is a single byte; the others carry their length.
        let next = if seg[ofs] == 1 {
            ofs + 1
        } else if ofs + 1 < tcplen && seg[ofs + 1] > 1 {
            ofs + usize::from(seg[ofs + 1])
        } else {
            break;
        };
        if next > tcplen {
            break;
        }
        let opt = seg[ofs];
        if mode & 2 != 0 {
            fp.push(opt);
        }
        if opt == 2 && ofs + 3 < tcplen {
            tcpmss = be16(seg, ofs + 2);
        } else if opt == 3 && ofs + 2 < tcplen {
            // The window scale, stored as 1..15 (0 when absent).
            let ws = seg[ofs + 2];
            tcpws = if ws > 14 { 15 } else { ws + 1 };
        }
        if opt >= 2 {
            opts |= 1 << if opt < 9 { opt - 2 } else { 7 };
        }
        ofs = next;
    }
    // The header length in 4-byte words sits in the high nibble, the window scale in the low.
    fp[2] = ((tcplen << 2) as u8) | tcpws;
    fp[3..5].copy_from_slice(&tcpwin.to_be_bytes());
    fp[5..7].copy_from_slice(&tcpmss.to_be_bytes());
    fp[7] = opts;
    // Mode 2's option kinds were appended in the loop above; mode 4's source address follows.
    if mode & 4 != 0 {
        fp.extend_from_slice(ipsrc);
    }
    Some(fp)
}

pub(super) fn prep_ip_fp(args: &[Arg], _: &PrepEnv) -> Result<Data, String> {
    let mode = match args.first() {
        None => 0,
        Some(Arg::Int(v)) => *v as u64,
        Some(_) => return Err("the mode must be an integer".into()),
    };
    Ok(Data::Mask(mode))
}

pub(super) fn c_ip_fp<'s>(s: Sample<'s>, p: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    let mode = match p.data {
        Data::Mask(m) => m,
        _ => 0,
    };
    let b = bytes_of(s)?;
    bin(&ip_fingerprint(&b, mode)?)
}

// --- TCP (tcp.*) --------------------------------------------------------------------------------

/// The length of the TCP header including options, or 0 when the segment is too short.
fn tcp_header_length(b: &[u8]) -> usize {
    if b.len() < 20 {
        return 0;
    }
    let ofs = usize::from(b[12] >> 4) * 4;
    if ofs < 20 || b.len() < ofs { 0 } else { ofs }
}

/// The offset of the option of kind `opt` in the header of length `len`, or 0 when absent.
fn tcp_find_opt(b: &[u8], len: usize, opt: u8) -> usize {
    let mut next = 20;
    loop {
        let curr = next;
        if curr >= len {
            return 0;
        }
        if b[next] == 0 {
            // end of options
            return 0;
        }
        if b[next] == 1 {
            next += 1;
        } else if next + 1 < len && b[next + 1] > 1 {
            next += usize::from(b[next + 1]);
        } else {
            return 0;
        }
        if b[curr] == opt && next <= len {
            return curr;
        }
    }
}

/// Runs `f` on the header of `b` when it is complete, with its length and option finder.
fn with_tcp<'s>(s: Sample<'s>, f: impl FnOnce(&[u8], usize) -> Option<Sample<'static>>) -> Option<Sample<'static>> {
    let b = bytes_of(s)?;
    let len = tcp_header_length(&b);
    if len == 0 {
        return None;
    }
    f(&b, len)
}

pub(super) fn c_tcp_src<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    with_tcp(s, |b, _| int(be16(b, 0)))
}

pub(super) fn c_tcp_dst<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    with_tcp(s, |b, _| int(be16(b, 2)))
}

pub(super) fn c_tcp_seq<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    with_tcp(s, |b, _| int(be32(b, 4)))
}

pub(super) fn c_tcp_flags<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    with_tcp(s, |b, _| int(b[13]))
}

pub(super) fn c_tcp_win<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    with_tcp(s, |b, _| int(be16(b, 14)))
}

pub(super) fn c_tcp_opt_mss<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    with_tcp(s, |b, len| {
        let ofs = tcp_find_opt(b, len, 2);
        // The MSS option is always 4 bytes long.
        let ofs = if ofs != 0 && b[ofs + 1] != 4 { 0 } else { ofs };
        int(if ofs != 0 { be16(b, ofs + 2) } else { 0 })
    })
}

pub(super) fn c_tcp_opt_sack<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    with_tcp(s, |b, len| int(i64::from(tcp_find_opt(b, len, 4) != 0)))
}

pub(super) fn c_tcp_opt_tsopt<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    with_tcp(s, |b, len| int(i64::from(tcp_find_opt(b, len, 8) != 0)))
}

pub(super) fn c_tcp_opt_tsval<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    with_tcp(s, |b, len| {
        let ofs = tcp_find_opt(b, len, 8);
        // The timestamp option is always 10 bytes long.
        let ofs = if ofs != 0 && b[ofs + 1] != 10 { 0 } else { ofs };
        int(if ofs != 0 { be32(b, ofs + 2) } else { 0 })
    })
}

pub(super) fn c_tcp_opt_wsopt<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    with_tcp(s, |b, len| int(i64::from(tcp_find_opt(b, len, 3) != 0)))
}

pub(super) fn c_tcp_opt_wscale<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    with_tcp(s, |b, len| {
        let ofs = tcp_find_opt(b, len, 3);
        // The window scale option is always 3 bytes long.
        let ofs = if ofs != 0 && b[ofs + 1] != 3 { 0 } else { ofs };
        int(if ofs != 0 { b[ofs + 2] } else { 0 })
    })
}

/// The kinds of the options, in header order, one byte each (the end-of-options is not
/// included).
pub(super) fn c_tcp_options_list<'s>(s: Sample<'s>, _: &Prepared, _: &dyn Ctx, _: &mut Scratch) -> Option<Sample<'s>> {
    with_tcp(s, |b, len| {
        let mut kinds = Vec::new();
        let mut ofs = 20;
        while ofs < len {
            if b[ofs] == 0 {
                break;
            }
            kinds.push(b[ofs]);
            if b[ofs] == 1 {
                ofs += 1;
            } else if ofs + 1 < len && b[ofs + 1] > 1 {
                ofs += usize::from(b[ofs + 1]);
            } else {
                break;
            }
        }
        Some(Sample::Bin(Cow::Owned(kinds)))
    })
}
