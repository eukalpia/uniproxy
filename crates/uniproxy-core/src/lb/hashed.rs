//! Hash-selected servers: `hash-type` (map-based, consistent, or our rendezvous) and the
//! bounded load of `hash-balance-factor`.

use std::net::IpAddr;
use std::sync::Arc;

use uniproxy_config::model::{Affinity, HashConfig, HashFunction, HashMethod as ConfigMethod, NodeKey};
use xxhash_rust::xxh32::xxh32;

use crate::hashing::{ChashRing, HashFunc, MapTable, full_hash};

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

/// The effective weight, which grows with `slowstart` at every moment, in 16 steps: each of them costs
/// a new table on every thread.
fn weight_in_steps(s: &Server) -> u16 {
    let (now, full) = (s.effective_weight(), s.weight());
    let step = (full / 16).max(1);
    if now >= full { full } else { (now / step * step).max(1).min(now) }
}

/// The seed of a server's points, as `chash_compute_server_key` of HAProxy makes it. With `name`
/// it is the address as written, not the position: a reordered configuration moves nothing.
fn node_key(s: &Server, by: NodeKey) -> u64 {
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

/// The table of one picker for `map-based` or `consistent`. Built for the servers in use and
/// rebuilt only when that set or a weight changes, so a request does not pay for a rebuild.
pub(super) struct Table {
    /// Per server: its effective weight (`slowstart` included) while in the tier in use, 0 otherwise.
    /// Compared on every pick.
    key: Vec<u16>,
    built: Built,
    /// Reused buffer for the servers a ring walk must skip.
    skip: Vec<usize>,
    rebuilds: usize,
}

enum Built {
    None,
    Map(MapTable),
    Ring(ChashRing),
}

impl Table {
    pub(super) fn new() -> Table {
        Table { key: Vec::new(), built: Built::None, skip: Vec::new(), rebuilds: 0 }
    }

    /// The servers are others: the next pick builds it again.
    pub(super) fn forget(&mut self) {
        self.key.clear();
        self.built = Built::None;
    }

    pub(super) fn rebuilds(&self) -> usize {
        self.rebuilds
    }

    /// Brings the table in line with `tier` (the usable servers of the tier in use) and the
    /// current weights. Allocates only when it rebuilds.
    pub(super) fn sync(&mut self, options: HashOptions, servers: &[Arc<Server>], tier: &[bool]) {
        let method = options.method;
        let same = self.key.len() == servers.len()
            && self.key.iter().zip(servers).zip(tier).all(|((&k, s), &t)| k == if t { weight_in_steps(s) } else { 0 });
        if same {
            return;
        }
        self.rebuilds += 1;
        self.key.clear();
        self.key.extend(servers.iter().zip(tier).map(|(s, &t)| if t { weight_in_steps(s) } else { 0 }));
        // As HAProxy's chash, the ring is made of the effective weights: slowstart moves them.
        let weights: Vec<u16> = servers.iter().map(|s| weight_in_steps(s)).collect();
        self.built = match method {
            HashMethod::MapBased => Built::Map(MapTable::build(&weights, tier)),
            HashMethod::Consistent => {
                let ring: Vec<(u64, u16)> = servers.iter().zip(&weights).map(|(s, &w)| (node_key(s, options.key), w)).collect();
                Built::Ring(ChashRing::build(&ring, tier))
            }
            HashMethod::Rendezvous => Built::None,
        };
    }

    /// The first eligible server at or after the slot (or ring point) of `hash`.
    pub(super) fn pick(&mut self, elig: &[bool], hash: u32) -> Option<usize> {
        match &self.built {
            Built::None => None,
            Built::Map(m) => {
                let slots = m.slots();
                let n = slots.len();
                if n == 0 {
                    return None;
                }
                // Stepping on in slot order keeps the second choice fixed for the same key.
                let start = hash as usize % n;
                (0..n).map(|k| slots[(start + k) % n]).find(|&s| elig[s])
            }
            Built::Ring(r) => {
                self.skip.clear();
                self.skip.extend((0..elig.len()).filter(|&i| !elig[i]));
                r.pick(hash, &self.skip, &|_| 0, None)
            }
        }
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
