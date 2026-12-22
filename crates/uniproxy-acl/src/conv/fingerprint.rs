//! The `ip.fp` fingerprint (configuration.txt 7.3.1): invariant IP and TCP header fields,
//! computed as `ip_fp` in `src/net_helper.c` does.

use super::net::{be16, ip_header_length, tcp_header_length};

/// `ip.fp([mode])`: an 8-byte fingerprint of invariant IP and TCP header fields (configuration.txt
/// 7.3.1), with the TTL, the TCP option kinds and the source address appended by the mode bits
/// 1, 2 and 4. Follows `ip_fp` in `src/net_helper.c`.
pub(super) fn ip_fingerprint(b: &[u8], mode: u64) -> Option<Vec<u8>> {
    let ver = b.first()? >> 4;
    let (ipext, iptos, mut pktlen, ipdf, ipttl, ipsrc) = ip_fields(b, ver)?;
    // Eight bytes; the optional TTL goes right after them.
    let mut fp = vec![0u8; 8];
    fp[0] = iptos;
    if mode & 1 != 0 {
        fp.push(ipttl);
    }
    let ttl_class = ttl_class_bits(ipttl);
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
    let (tcpmss, tcpws, opts) = tcp_options(seg, tcplen, mode, &mut fp);
    // The header length in 4-byte words sits in the high nibble, the window scale in the low.
    fp[2] = ((tcplen << 2) as u8) | tcpws;
    fp[3..5].copy_from_slice(&tcpwin.to_be_bytes());
    fp[5..7].copy_from_slice(&tcpmss.to_be_bytes());
    fp[7] = opts;
    // Mode 2's option kinds were appended by `tcp_options`; mode 4's source address follows.
    if mode & 4 != 0 {
        fp.extend_from_slice(ipsrc);
    }
    Some(fp)
}

/// The header fields the fingerprint reads: (ext, tos, packet length, DF, TTL or hop limit,
/// source address).
type IpFields<'a> = (bool, u8, u16, bool, u8, &'a [u8]);

/// The header fields the fingerprint reads, for an IPv4 (`ver` 4) or IPv6 (`ver` 6) packet.
fn ip_fields(b: &[u8], ver: u8) -> Option<IpFields<'_>> {
    match ver {
        4 => {
            if b.len() < 20 {
                return None;
            }
            let iplen = usize::from(b[0] & 0xf) * 4;
            if b.len() < iplen {
                return None;
            }
            Some(((b[0] & 0xf) != 5, b[1], be16(b, 2), b[6] & 0x40 != 0, b[8], &b[12..16]))
        }
        6 => {
            if b.len() < 40 {
                return None;
            }
            let next = b[6];
            Some((
                next != 6 && next != 17,
                (be16(b, 0) >> 4) as u8,
                40u16.wrapping_add(be16(b, 4)),
                true,
                b[7],
                &b[8..24],
            ))
        }
        _ => None,
    }
}

/// Only two bits of the TTL are kept: <=32, <=64, <=128, <=255.
fn ttl_class_bits(ipttl: u8) -> u8 {
    if ipttl > 64 {
        if ipttl > 128 { 3 } else { 2 }
    } else if ipttl > 32 {
        1
    } else {
        0
    }
}

/// Walks the TCP options of `seg` (`tcplen` bytes of header). With mode bit 2 each option kind is
/// appended to `fp`. Returns the MSS, the window scale and the bit set of option kinds.
fn tcp_options(seg: &[u8], tcplen: usize, mode: u64, fp: &mut Vec<u8>) -> (u16, u8, u8) {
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
    (tcpmss, tcpws, opts)
}
