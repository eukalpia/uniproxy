//! One name's resolution: the `Entry` state (idle, or a query in flight), the queries sent for it,
//! its timeouts and hold, and the collection of unused entries (`gc_auto`).

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::time::Instant;
use crate::name::Name;
use crate::rng::Rng;
use super::answers::rank;
use crate::config::{Accept, Config, Family, Network};
use crate::wire::{self, TYPE_SRV};
use super::{Entry, ID_TRIES, Key, Resolvers, Status, other_family};

impl Entry {
    pub(super) fn new(key: Key, family: Family, nets: Vec<Network>, prefer_type: u16) -> Entry {
        Entry {
            key,
            family,
            nets,
            prefer_type,
            query_type: prefer_type,
            query_id: None,
            tries: 0,
            last_query: None,
            last_resolution: None,
            last_valid: None,
            responded: Vec::new(),
            nb_responses: 0,
            last_failure: None,
            status: Status::None,
            addrs: Vec::new(),
            ignore_weight: false,
            allow_dup_ip: false,
            slots: Vec::new(),
            srv_items: Vec::new(),
            ar_items: Vec::new(),
            auto_target: false,
        }
    }
}

impl Entry {
    /// When the entry has something to do next: a retry, or the next resolution. `None`: now.
    pub(super) fn due(&self, cfg: &Config) -> Option<Instant> {
        match self.query_id {
            Some(_) => self.last_query.map(|t| t + cfg.timeout_retry),
            None => self.last_resolution.map(|t| t + cfg.timeout_resolve),
        }
    }
}

impl<R: Rng> Resolvers<R> {
    // ---- internals -------------------------------------------------------------------

    /// Addresses of an address resolution, ranked, held as in [`Resolvers::results`].
    pub(super) fn addrs_of(&self, name: &Name) -> Vec<IpAddr> {
        let key = Key {
            name: name.clone(),
            srv: false,
        };
        self.entries.get(&key).map_or_else(Vec::new, |e| {
            rank(e.addrs.iter().map(|i| i.addr).filter(|a| self.cfg.accept.takes(a)).collect(), e.family, &e.nets)
        })
    }

    pub(super) fn hold_for(&self, status: Status) -> std::time::Duration {
        let hold = &self.cfg.hold;
        match status {
            Status::Nx => hold.nx,
            Status::Refused => hold.refused,
            Status::Timeout => hold.timeout,
            Status::Other => hold.other,
            Status::None | Status::Valid => std::time::Duration::ZERO,
        }
    }

    fn fresh_id(&mut self) -> Option<u16> {
        for _ in 0..ID_TRIES {
            let id = self.rng.next_u32() as u16;
            if !self.ids.contains_key(&id) {
                return Some(id);
            }
        }
        None
    }

    /// Sends the entry's current query to every nameserver under a new id.
    pub(super) fn send(&mut self, key: &Key, now: Instant) {
        let Some(id) = self.fresh_id() else {
            // No free id. The entry stays idle and the next poll tries again. Its old id goes
            // too: a late answer to it must not find the entry.
            if let Some(entry) = self.entries.get_mut(key)
                && let Some(old) = entry.query_id.take()
            {
                self.ids.remove(&old);
            }
            return;
        };
        let payload = self.cfg.accepted_payload_size as u16;
        let nameservers = self.cfg.nameservers.len();
        let Some(entry) = self.entries.get_mut(key) else {
            return;
        };
        if let Some(old) = entry.query_id.replace(id) {
            self.ids.remove(&old);
        }
        self.ids.insert(id, key.clone());
        entry.last_query = Some(now);
        entry.nb_responses = 0;
        entry.responded = vec![false; nameservers];
        let bytes = wire::encode_query(id, &key.name, entry.query_type, payload);
        for ns in 0..nameservers {
            self.outbox.push((ns, bytes.clone()));
        }
    }

    /// `resolv_run_resolution` plus the idle half of `process_resolvers`.
    pub(super) fn poll_idle(&mut self, key: &Key, now: Instant) {
        let Some(entry) = self.entries.get_mut(key) else {
            return;
        };
        if let Some(last) = entry.last_resolution
            && now < last + self.cfg.timeout_resolve
        {
            return;
        }
        entry.query_type = entry.prefer_type;
        entry.tries = self.cfg.resolve_retries - 1;
        self.send(key, now);
    }

    /// The timeout half of `process_resolvers`: a retry, a query-type change, or a final report.
    pub(super) fn poll_in_flight(&mut self, key: &Key, now: Instant) {
        let Some(entry) = self.entries.get(key) else {
            return;
        };
        let Some(last_query) = entry.last_query else {
            return;
        };
        if now < last_query + self.cfg.timeout_retry {
            return;
        }
        if entry.tries == 0 {
            let failure = if entry.nb_responses == 0 {
                None
            } else {
                entry.last_failure
            };
            self.report_error(key, now, failure);
            return;
        }
        let Some(entry) = self.entries.get_mut(key) else {
            return;
        };
        if entry.nb_responses == 0 || entry.query_type != entry.prefer_type {
            // Nothing answered, or the fallback already ran: a full attempt.
            entry.query_type = entry.prefer_type;
            entry.tries -= 1;
        } else if entry.prefer_type == TYPE_SRV || self.cfg.accept != Accept::Both {
            entry.tries -= 1;
        } else {
            // Some answers came back and the preferred type is in use: switch family, no retry used.
            entry.query_type = other_family(entry.prefer_type);
        }
        self.send(key, now);
    }

    /// Removes internal target resolutions that no slot needs any more.
    pub(super) fn gc_auto(&mut self) {
        let mut referenced: BTreeSet<Name> = BTreeSet::new();
        for entry in self.entries.values().filter(|e| e.key.srv) {
            for slot in &entry.slots {
                if let Some((target, _)) = &slot.assigned
                    && !entry.ar_items.iter().any(|a| &a.target == target)
                {
                    referenced.insert(target.clone());
                }
            }
        }
        let stale: Vec<Key> = self
            .entries
            .iter()
            .filter(|(k, e)| e.auto_target && !referenced.contains(&k.name))
            .map(|(k, _)| k.clone())
            .collect();
        for key in stale {
            if let Some(entry) = self.entries.remove(&key)
                && let Some(id) = entry.query_id
            {
                self.ids.remove(&id);
            }
        }
    }
}
