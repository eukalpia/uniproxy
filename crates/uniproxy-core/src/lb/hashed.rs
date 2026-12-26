//! Hash-selected servers: `hash-type` (map-based, consistent, or our rendezvous) and the
//! bounded load of `hash-balance-factor`.

use std::net::IpAddr;
use std::sync::Arc;

use uniproxy_config::model::{Affinity, HashConfig, HashFunction, HashMethod as ConfigMethod, NodeKey};
use xxhash_rust::xxh32::xxh32;

use crate::hashing::{HashFunc, full_hash};

use super::server::Server;

/// The hash options of a configuration, as the balancer takes them (`hash-type`,
/// `hash-balance-factor`).
pub fn hash_options(h: &HashConfig) -> HashOptions {
    let method = match h.method {
        ConfigMethod::Rendezvous => HashMethod::Rendezvous,
        ConfigMethod::MapBased => HashMethod::MapBased,
        ConfigMethod::Consistent => HashMethod::Consistent,
    };
    HashOptions { method, balance_factor: h.balance_factor, key: h.key, affinity: h.affinity }
}

/// The hash function of a configuration (`hash-type <method> <function>`).
pub fn hash_func(f: HashFunction) -> HashFunc {
    match f {
        HashFunction::Sdbm => HashFunc::Sdbm,
        HashFunction::Djb2 => HashFunc::Djb2,
        HashFunction::Wt6 => HashFunc::Wt6,
        HashFunction::Crc32 => HashFunc::Crc32,
        HashFunction::None => HashFunc::None,
    }
}

/// How a hash picks a server (HAProxy `hash-type <method>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HashMethod {
    /// Weighted rendezvous (HRW). Our default: nothing to rebuild when servers change.
    #[default]
    Rendezvous,
    /// HAProxy `map-based`: `slots[hash % len]` over the servers in use.
    MapBased,
    /// HAProxy `consistent`: the nearest point of a ring of server replicas.
    Consistent,
}

/// `hash-type` and `hash-balance-factor` of a pool. Read by `balance source` and by the
/// hashing `balance uri|url_param|hdr`; other algorithms ignore them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HashOptions {
    pub method: HashMethod,
    /// Bounded load in percent of the average (`hash-balance-factor`); `None` is off.
    /// HAProxy applies it to `consistent` only, we also apply it to rendezvous; `map-based`
    /// ignores it, as HAProxy does.
    pub balance_factor: Option<u32>,
    /// `hash-key`: what the points of the `consistent` ring are made of.
    pub key: NodeKey,
    /// Whether a key waits for its own server when that one is full.
    pub affinity: Affinity,
}

/// The seed of a server's points, as `chash_compute_server_key` of HAProxy makes it. With `name`
/// it is the address as written, not the position: a reordered configuration moves nothing.
pub(super) fn node_key(s: &Server, by: NodeKey) -> u64 {
    // SRV_EWGHT_RANGE of HAProxy.
    let by_id = || u64::from(s.id().wrapping_mul(4096));
    let ip = |port: u32| match s.addr().ip().filter(|ip| !ip.is_unspecified()) {
        Some(IpAddr::V4(ip)) => Some(u64::from(full_hash(port.wrapping_add(u32::from_ne_bytes(ip.octets()))))),
        Some(IpAddr::V6(ip)) => Some(u64::from(xxh32(&ip.octets(), port))),
        None => None,
    };
    match by {
        NodeKey::Name => s.key,
        NodeKey::Id => by_id(),
        NodeKey::Id32 => u64::from(full_hash(s.id().swap_bytes())),
        NodeKey::Guid => s.guid().map_or_else(by_id, |guid| u64::from(xxh32(guid.as_bytes(), 0))),
        NodeKey::Addr => ip(0).unwrap_or_else(by_id),
        NodeKey::AddrPort => s.addr().port().and_then(|port| ip(full_hash(u32::from(port)))).unwrap_or_else(by_id),
    }
}

/// Bounded load, HAProxy `chash_server_is_eligible`: a server takes a request only while it
/// holds fewer than its share of `ceil((served + 1) * factor / 100)` slots, split by weight.
/// `factor` is at least 100. Clears `elig` for the servers over their share.
pub(super) fn bound(servers: &[Arc<Server>], tier: &[bool], elig: &mut [bool], factor: u32) {
    let served: u64 = servers.iter().map(|s| u64::from(s.active())).sum();
    let tot_weight: u64 = servers
        .iter()
        .zip(tier)
        .filter(|(_, t)| **t)
        .map(|(s, _)| u64::from(s.effective_weight()))
        .sum();
    if tot_weight == 0 {
        return;
    }
    let tot_slots = ((served + 1) * u64::from(factor)).div_ceil(100);
    let per_weight = tot_slots / tot_weight;
    let remainder = tot_slots % tot_weight;
    let mut cumulative = 0u64;
    for (i, (s, &t)) in servers.iter().zip(tier).enumerate() {
        if !t {
            continue;
        }
        let w = u64::from(s.effective_weight());
        // The remainder is shared out in proportion to weight, as HAProxy does.
        let share = (cumulative + w) * remainder / tot_weight - cumulative * remainder / tot_weight;
        let slots = (w * per_weight + share).max(1);
        cumulative += w;
        if u64::from(s.active()) >= slots {
            elig[i] = false;
        }
    }
}
