//! Test-only builders: hand-written responses with arbitrary records.
#![allow(dead_code)]

use uniproxy_dns::wire::{TYPE_A, TYPE_AAAA, TYPE_CNAME, TYPE_SRV};
use uniproxy_dns::{Config, Name, Nameserver, Resolvers, SplitMix64};

/// Uncompressed wire form of a dotted name.
pub fn wire(name: &str) -> Vec<u8> {
    Name::parse(name).unwrap().as_wire().to_vec()
}

/// One record for the builder.
pub struct Rr {
    pub owner: String,
    pub rtype: u16,
    pub ttl: u32,
    pub rdata: Vec<u8>,
}

pub fn a(owner: &str, ip: [u8; 4]) -> Rr {
    Rr {
        owner: owner.into(),
        rtype: TYPE_A,
        ttl: 60,
        rdata: ip.to_vec(),
    }
}

pub fn aaaa(owner: &str, ip: [u8; 16]) -> Rr {
    Rr {
        owner: owner.into(),
        rtype: TYPE_AAAA,
        ttl: 60,
        rdata: ip.to_vec(),
    }
}

pub fn cname(owner: &str, target: &str) -> Rr {
    Rr {
        owner: owner.into(),
        rtype: TYPE_CNAME,
        ttl: 60,
        rdata: wire(target),
    }
}

pub fn srv(owner: &str, weight: u16, port: u16, target: &str) -> Rr {
    let mut rdata = vec![0, 1];
    rdata.extend_from_slice(&weight.to_be_bytes());
    rdata.extend_from_slice(&port.to_be_bytes());
    rdata.extend_from_slice(&wire(target));
    Rr {
        owner: owner.into(),
        rtype: TYPE_SRV,
        ttl: 60,
        rdata,
    }
}

/// Builds an uncompressed response. `rcode` and `tc` go into the header.
pub fn response(
    id: u16,
    rcode: u8,
    tc: bool,
    qname: &str,
    qtype: u16,
    answers: &[Rr],
    additional: &[Rr],
) -> Vec<u8> {
    let mut flags: u16 = 0x8180 | (rcode as u16 & 0xf);
    if tc {
        flags |= 0x0200;
    }
    let mut out = Vec::new();
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&(answers.len() as u16).to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&(additional.len() as u16).to_be_bytes());
    out.extend_from_slice(&wire(qname));
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    for rr in answers.iter().chain(additional) {
        out.extend_from_slice(&wire(&rr.owner));
        out.extend_from_slice(&rr.rtype.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&rr.ttl.to_be_bytes());
        out.extend_from_slice(&(rr.rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(&rr.rdata);
    }
    out
}

/// Id of a query datagram.
pub fn query_id(datagram: &[u8]) -> u16 {
    u16::from_be_bytes([datagram[0], datagram[1]])
}

/// Question type of a query datagram.
pub fn query_qtype(datagram: &[u8]) -> u16 {
    let name_len = wire_len(&datagram[12..]);
    let at = 12 + name_len;
    u16::from_be_bytes([datagram[at], datagram[at + 1]])
}

fn wire_len(buf: &[u8]) -> usize {
    let mut i = 0;
    while buf[i] != 0 {
        i += 1 + buf[i] as usize;
    }
    i + 1
}

/// Copies `resp` with its transaction id replaced.
pub fn with_id(resp: &[u8], id: u16) -> Vec<u8> {
    let mut v = resp.to_vec();
    v[0..2].copy_from_slice(&id.to_be_bytes());
    v
}

/// Resolver with the given nameservers (named `ns0`, `ns1`, ...), default timers.
pub fn resolvers(nameservers: usize, seed: u64) -> Resolvers<SplitMix64> {
    let mut cfg = Config::default();
    for i in 0..nameservers {
        cfg.nameservers.push(Nameserver {
            name: format!("ns{i}"),
            addr: format!("10.0.0.{}:53", i + 1).parse().unwrap(),
        });
    }
    Resolvers::new(cfg, SplitMix64::new(seed)).unwrap()
}

/// Resolver with a custom config.
pub fn resolvers_with(cfg: Config, seed: u64) -> Resolvers<SplitMix64> {
    Resolvers::new(cfg, SplitMix64::new(seed)).unwrap()
}

/// Config with `n` nameservers.
pub fn config(n: usize) -> Config {
    let mut cfg = Config::default();
    for i in 0..n {
        cfg.nameservers.push(Nameserver {
            name: format!("ns{i}"),
            addr: format!("10.0.0.{}:53", i + 1).parse().unwrap(),
        });
    }
    cfg
}

/// Captured responses from 1.1.1.1 (captured on the development machine; ids are rewritten by tests).
pub mod captured {
    pub const A_EXAMPLE: &str = "4f0081800001000200000001076578616d706c6503636f6d0000010001c00c000100010000007400046814179ac00c00010001000000740004ac4293f300002904d0000000000000";
    pub const AAAA_EXAMPLE: &str = "4f0181800001000200000001076578616d706c6503636f6d00001c0001c00c001c00010000001a00102606470000100000000000006814179ac00c001c00010000001a0010260647000010000000000000ac4293f300002904d0000000000000";
    pub const CNAME_WWW_GITHUB: &str = "4f0281800001000200000001037777770667697468756203636f6d0000010001c00c0005000100000df40002c010c010000100010000002000048c52790300002904d0000000000000";
    pub const SRV_XMPP_GMAIL: &str = "4f03818300010000000100010c5f786d70702d736572766572045f74637005676d61696c03636f6d0000210001c01e000600010000003c002d036e733106676f6f676c65c02409646e732d61646d696ec03d3d469b7b0000038400000384000007080000003c00002904d0000000000000";
    pub const NXDOMAIN: &str = "4f108183000100000001000110756e6970726f78792d6e782d7465737407696e76616c69640000010001000006000100015180004001610c726f6f742d73657276657273036e657400056e73746c640c766572697369676e2d67727303636f6d0078c40592000007080000038400093a800001518000002904d0000000000000";
    pub const SRV_JITSI: &str = "5200818000010005000000010c5f786d70702d736572766572045f746370056a69747369036f72670000210001c00c002100010000012600210014000014950c786d70702d73657276657233016c06676f6f676c6503636f6d00c00c002100010000012600200005000014950b786d70702d736572766572016c06676f6f676c6503636f6d00c00c002100010000012600210014000014950c786d70702d73657276657232016c06676f6f676c6503636f6d00c00c002100010000012600210014000014950c786d70702d73657276657234016c06676f6f676c6503636f6d00c00c002100010000012600210014000014950c786d70702d73657276657231016c06676f6f676c6503636f6d0000002904d0000000000000";

    pub fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
}
