//! Answers: the classification of a datagram, the errors that hold a name back, and how the address
//! answers update a name (`rank`, `ha_weight`, `apply_addrs`).

use std::cmp::Reverse;
use std::net::IpAddr;
use std::time::Instant;
use crate::rng::Rng;
use crate::config::{Accept, Family, Network};
use crate::validate::{self, Answers, Failure};
use crate::wire::{self, Message, RCODE_NOERROR, RCODE_NXDOMAIN, RCODE_REFUSED, RCODE_SERVFAIL, TYPE_A, TYPE_SRV};
use super::{AddrItem, Entry, Key, Resolvers, Status, other_family, status_of};

/// Ranks addresses like `resolv_get_ip_from_response`: the preferred family
/// scores 8, an address in a `resolve-net` network scores 4. The sort is stable,
/// so ties keep the response order.
pub(super) fn rank(addrs: Vec<IpAddr>, family: Family, nets: &[Network]) -> Vec<IpAddr> {
    let score = |ip: &IpAddr| {
        let fam = match (family, ip) {
            (Family::Ipv4, IpAddr::V4(_)) | (Family::Ipv6, IpAddr::V6(_)) => 8,
            _ => 0,
        };
        let net = if nets.iter().any(|n| n.contains(*ip)) {
            4
        } else {
            0
        };
        fam + net
    };
    let mut scored: Vec<(u32, IpAddr)> = addrs.into_iter().map(|a| (score(&a), a)).collect();
    scored.sort_by_key(|(s, _)| Reverse(*s));
    scored.into_iter().map(|(_, a)| a).collect()
}

/// Maps the DNS weight to HAProxy's server weight, as `resolv_check_response` does.
pub(super) fn ha_weight(dns_weight: u16) -> u32 {
    (dns_weight as u32).div_ceil(256)
}

impl<R: Rng> Resolvers<R> {
    /// `resolv_process_responses` for a response that is not valid.
    pub(super) fn on_error_response(&mut self, key: &Key, now: Instant) {
        let Some(entry) = self.entries.get(key) else {
            return;
        };
        if entry.nb_responses < self.cfg.nameservers.len() {
            // Wait for the other nameservers; the first valid answer still wins.
            return;
        }
        if entry.query_type != entry.prefer_type {
            // The fallback already ran. Report only when the retry budget is spent.
            if entry.tries == 0 {
                let failure = entry.last_failure;
                self.report_error(key, now, failure);
            }
            return;
        }
        if entry.prefer_type == TYPE_SRV || self.cfg.accept != Accept::Both {
            // SRV has no family fallback, nor has a family that is the only one: wait for the retry
            // timer.
            return;
        }
        // Address query: try the other family at once, without using a retry.
        if let Some(entry) = self.entries.get_mut(key) {
            entry.query_type = other_family(entry.prefer_type);
        }
        self.send(key, now);
    }

    /// Maps a response to records or to a failure. Order follows `resolv_validate_dns_response`.
    pub(super) fn classify(&self, bytes: &[u8], header: &wire::Header, key: &Key) -> Result<Answers, Failure> {
        let qtype = self.entries.get(key).map_or(TYPE_A, |e| e.query_type);
        match header.rcode {
            RCODE_NOERROR => {}
            RCODE_NXDOMAIN => return Err(Failure::Nx),
            RCODE_REFUSED => return Err(Failure::Refused),
            RCODE_SERVFAIL => return Err(Failure::ServFail),
            other => return Err(Failure::OtherRcode(other)),
        }
        if header.truncated {
            return Err(Failure::Truncated);
        }
        let msg = Message::decode(bytes).map_err(|_| Failure::Malformed)?;
        validate::check(&msg, &key.name, qtype)
    }

    /// A valid answer: refresh the stored records, finish the query, and set the next resolve time.
    pub(super) fn finish_valid(&mut self, key: &Key, answers: Answers, now: Instant) {
        let Some(entry) = self.entries.get_mut(key) else {
            return;
        };
        if let Some(id) = entry.query_id.take() {
            self.ids.remove(&id);
        }
        entry.status = Status::Valid;
        entry.last_valid = Some(now);
        entry.last_resolution = Some(now);
        entry.last_failure = None;
        entry.query_type = entry.prefer_type;
        entry.tries = 0;
        entry.responded.clear();
        entry.nb_responses = 0;
        if key.srv {
            self.apply_srv(key, answers, now);
        } else {
            let obsolete = self.cfg.hold.obsolete;
            apply_addrs(entry, answers.addrs, now, obsolete);
        }
    }

    /// The report of a finished resolution with an error, or a timeout (`None`).
    /// Keeps the last good answer while the hold period lasts (server.c).
    pub(super) fn report_error(&mut self, key: &Key, now: Instant, failure: Option<Failure>) {
        let status = status_of(failure);
        let hold = self.hold_for(status);
        let Some(entry) = self.entries.get_mut(key) else {
            return;
        };
        if let Some(id) = entry.query_id.take() {
            self.ids.remove(&id);
        }
        let keep = entry.last_valid.is_some_and(|valid| now < valid + hold);
        entry.status = status;
        entry.last_resolution = Some(now);
        entry.query_type = entry.prefer_type;
        entry.tries = 0;
        entry.last_failure = None;
        entry.responded.clear();
        entry.nb_responses = 0;
        if !keep {
            entry.addrs.clear();
            for slot in &mut entry.slots {
                slot.assigned = None;
            }
            entry.srv_items.clear();
            entry.ar_items.clear();
        }
        if key.srv && !keep {
            self.gc_auto();
        }
    }
}

/// `resolv_check_response` for address records: refresh, then drop what is obsolete.
fn apply_addrs(
    entry: &mut Entry,
    addrs: Vec<(IpAddr, u32)>,
    now: Instant,
    obsolete: std::time::Duration,
) {
    for (addr, ttl) in addrs {
        if let Some(item) = entry.addrs.iter_mut().find(|i| i.addr == addr) {
            item.last_seen = now;
            item.ttl = ttl;
        } else {
            entry.addrs.push(AddrItem {
                addr,
                ttl,
                last_seen: now,
            });
        }
    }
    entry.addrs.retain(|i| !(i.last_seen + obsolete < now));
}
