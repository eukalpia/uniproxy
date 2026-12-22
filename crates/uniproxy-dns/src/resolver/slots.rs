//! SRV names: the server-template slots that an SRV answer fills, their status, and how the answer
//! updates them (`apply_srv`).

use std::net::IpAddr;
use std::time::Instant;
use crate::name::Name;
use crate::rng::Rng;
use crate::config::Family;
use crate::validate::Answers;
use crate::wire::{TYPE_A, TYPE_AAAA};
use super::answers::{ha_weight, rank};
use super::{ArItem, Entry, Key, Resolvers, Slot, SrvItem, Status};

impl<R: Rng> Resolvers<R> {
    /// Server-template slots of an SRV name. Empty when the name is unknown.
    pub fn srv_slots(&self, name: &str) -> Vec<Slot> {
        let Ok(name) = Name::parse(name) else {
            return Vec::new();
        };
        let Some(entry) = self.entries.get(&Key { name, srv: true }) else {
            return Vec::new();
        };
        let mut used: Vec<IpAddr> = Vec::new();
        let mut out = Vec::with_capacity(entry.slots.len());
        for (index, slot) in entry.slots.iter().enumerate() {
            let Some((target, port)) = &slot.assigned else {
                out.push(Slot {
                    index,
                    target: None,
                    port: 0,
                    weight: None,
                    dns_weight: None,
                    addr: None,
                });
                continue;
            };
            let dns_weight = entry
                .srv_items
                .iter()
                .find(|i| &i.target == target && i.port == *port)
                .filter(|_| !entry.ignore_weight)
                .map(|i| i.weight);
            // An additional record wins over an address query of the target.
            let mut candidates: Vec<IpAddr> = entry
                .ar_items
                .iter()
                .filter(|a| &a.target == target)
                .map(|a| a.addr)
                .collect();
            if candidates.is_empty() {
                candidates = self.addrs_of(target);
            }
            let candidates = rank(candidates, entry.family, &entry.nets);
            let addr = candidates
                .into_iter()
                .find(|a| entry.allow_dup_ip || !used.contains(a));
            if let Some(a) = addr {
                used.push(a);
            }
            out.push(Slot {
                index,
                target: Some(target.to_string()),
                port: *port,
                weight: dns_weight.map(ha_weight),
                dns_weight,
                addr,
            });
        }
        out
    }

    /// How many servers the SRV records name. There may be more than slots.
    pub fn srv_count(&self, name: &str) -> usize {
        let Ok(name) = Name::parse(name) else { return 0 };
        self.entries.get(&Key { name, srv: true }).map_or(0, |e| e.srv_items.len())
    }

    /// Status of an SRV name's last resolution.
    pub fn srv_status(&self, name: &str) -> Status {
        let Ok(name) = Name::parse(name) else {
            return Status::None;
        };
        self.entries
            .get(&Key { name, srv: true })
            .map_or(Status::None, |e| e.status)
    }

    /// SRV answer handling: `resolv_srvrq` and `resolv_check_response` in HAProxy.
    pub(super) fn apply_srv(&mut self, key: &Key, answers: Answers, now: Instant) {
        let obsolete = self.cfg.hold.obsolete;
        let Some(entry) = self.entries.get_mut(key) else {
            return;
        };
        let (family, nets) = (entry.family, entry.nets.clone());

        // 1. Refresh items, add new ones. Identity is (target, port), not position.
        for rec in answers.srv {
            if let Some(item) = entry
                .srv_items
                .iter_mut()
                .find(|i| i.target == rec.target && i.port == rec.port)
            {
                item.weight = rec.weight;
                item.last_seen = now;
            } else {
                entry.srv_items.push(SrvItem {
                    target: rec.target,
                    port: rec.port,
                    weight: rec.weight,
                    last_seen: now,
                });
            }
        }
        for (target, addr, _ttl) in answers.additional {
            if let Some(item) = entry
                .ar_items
                .iter_mut()
                .find(|a| a.target == target && a.addr == addr)
            {
                item.last_seen = now;
            } else {
                entry.ar_items.push(ArItem {
                    target,
                    addr,
                    last_seen: now,
                });
            }
        }

        // 2. Drop items not refreshed for longer than `hold obsolete`.
        entry.srv_items.retain(|i| !(i.last_seen + obsolete < now));
        entry.ar_items.retain(|a| !(a.last_seen + obsolete < now));

        // 3. A slot whose item disappeared is released. It keeps its memory.
        for slot in &mut entry.slots {
            if let Some((target, port)) = &slot.assigned {
                let alive = entry
                    .srv_items
                    .iter()
                    .any(|i| &i.target == target && i.port == *port);
                if !alive {
                    slot.assigned = None;
                }
            }
        }

        // 4. Give each item without a slot one. Order: its own slot if it
        //    has one (step 1 of the search, handled above by the `any`
        //    check), else a free slot that remembers it, else the lowest free slot.
        let items: Vec<(Name, u16)> = entry
            .srv_items
            .iter()
            .map(|i| (i.target.clone(), i.port))
            .collect();
        for item in items {
            if entry
                .slots
                .iter()
                .any(|s| s.assigned.as_ref() == Some(&item))
            {
                continue;
            }
            let free = entry
                .slots
                .iter()
                .position(|s| s.assigned.is_none() && s.memory.as_ref() == Some(&item))
                .or_else(|| entry.slots.iter().position(|s| s.assigned.is_none()));
            if let Some(index) = free {
                entry.slots[index].assigned = Some(item.clone());
                entry.slots[index].memory = Some(item);
            }
        }

        // 5. Targets that have no additional address need their own A/AAAA resolution.
        let mut needed: Vec<Name> = Vec::new();
        for slot in &entry.slots {
            if let Some((target, _)) = &slot.assigned {
                let has_ar = entry.ar_items.iter().any(|a| &a.target == target);
                if !has_ar && !needed.contains(target) {
                    needed.push(target.clone());
                }
            }
        }
        for target in needed {
            let k = Key {
                name: target.clone(),
                srv: false,
            };
            let prefer = if family == Family::Ipv4 {
                TYPE_A
            } else {
                TYPE_AAAA
            };
            self.entries.entry(k.clone()).or_insert_with(|| {
                let mut e = Entry::new(k, family, nets.clone(), prefer);
                e.auto_target = true;
                e
            });
        }
        self.gc_auto();
    }
}
