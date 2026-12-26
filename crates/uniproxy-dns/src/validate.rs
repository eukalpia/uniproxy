//! Response validation: CNAME chains, record filtering, SRV additional records.

use std::net::IpAddr;

use crate::name::Name;
use crate::wire::{CLASS_IN, Message, RData, TYPE_A, TYPE_AAAA, TYPE_SRV};

/// Longest CNAME chain accepted for one query.
pub const MAX_CNAME_CHAIN: usize = 8;

/// Why a response did not yield usable records.
///
/// Every variant except the rcode and TC ones is reported to the resolver as
/// an invalid response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    /// RCODE NXDOMAIN.
    Nx,
    /// RCODE REFUSED.
    Refused,
    /// RCODE SERVFAIL.
    ServFail,
    /// Any other non-zero RCODE.
    OtherRcode(u8),
    /// TC bit set. TCP fallback is not supported.
    Truncated,
    /// The message does not decode.
    Malformed,
    /// No record of the asked type for the query name.
    NoAnswer,
    /// CNAME chain longer than [`MAX_CNAME_CHAIN`] or looping.
    CnameChain,
}

/// One SRV answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SrvRec {
    pub target: Name,
    pub port: u16,
    pub weight: u16,
    pub ttl: u32,
}

/// Records of a valid response that the resolver will use.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Answers {
    /// Addresses of the query name (A for A queries, AAAA for AAAA queries).
    pub addrs: Vec<(IpAddr, u32)>,
    /// SRV answers (SRV queries only).
    pub srv: Vec<SrvRec>,
    /// Address records from the additional section that belong to SRV targets.
    pub additional: Vec<(Name, IpAddr, u32)>,
}

/// The name that the CNAME chain of the answers leads to from `qname`.
pub(crate) fn end_of_chain(msg: &Message, qname: &Name) -> Result<Name, Failure> {
    let mut current = qname.clone();
    let mut hops = 0usize;
    while let Some(target) = msg.answers.iter().find_map(|rr| match &rr.data {
        RData::Cname(t) if rr.name == current && rr.class == CLASS_IN => Some(t.clone()),
        _ => None,
    }) {
        hops += 1;
        if hops > MAX_CNAME_CHAIN {
            return Err(Failure::CnameChain);
        }
        current = target;
    }
    Ok(current)
}

/// Checks a fully decoded response against the outstanding question.
pub(crate) fn check(msg: &Message, qname: &Name, qtype: u16) -> Result<Answers, Failure> {
    // Records that are not on the chain are ignored, so an attacker cannot slip an address for
    // another name into a legitimate answer.
    let current = end_of_chain(msg, qname)?;
    let mut out = Answers::default();
    // Records of another class are not about the Internet, whatever their owner says.
    for rr in msg
        .answers
        .iter()
        .filter(|rr| rr.name == current && rr.class == CLASS_IN)
    {
        match (qtype, &rr.data) {
            (TYPE_A, RData::A(ip)) => out.addrs.push((IpAddr::V4(*ip), rr.ttl)),
            (TYPE_AAAA, RData::Aaaa(ip)) => out.addrs.push((IpAddr::V6(*ip), rr.ttl)),
            (
                TYPE_SRV,
                RData::Srv {
                    weight,
                    port,
                    target,
                    ..
                },
            ) if !target.labels().is_empty() => out.srv.push(SrvRec {
                target: target.clone(),
                port: *port,
                weight: *weight,
                ttl: rr.ttl,
            }),
            _ => {}
        }
    }
    if out.addrs.is_empty() && out.srv.is_empty() {
        return Err(Failure::NoAnswer);
    }

    // RFC 2782 section 2 and HAProxy's resolv_check_response: an additional
    // address is used only when its owner is the target of an SRV record.
    if qtype == TYPE_SRV {
        for rr in &msg.additional {
            let wanted = rr.class == CLASS_IN && out.srv.iter().any(|s| s.target == rr.name);
            if !wanted {
                continue;
            }
            match &rr.data {
                RData::A(ip) => out
                    .additional
                    .push((rr.name.clone(), IpAddr::V4(*ip), rr.ttl)),
                RData::Aaaa(ip) => out
                    .additional
                    .push((rr.name.clone(), IpAddr::V6(*ip), rr.ttl)),
                _ => {}
            }
        }
    }
    Ok(out)
}
