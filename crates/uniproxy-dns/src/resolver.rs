//! The resolution state machine.
//!
//! One [`Resolvers`] owns every name. A name is an [`Entry`] that alternates
//! between idle (waiting for `timeout resolve`) and in flight (waiting for an
//! answer or for `timeout retry`). The rules follow HAProxy's `resolvers.c`:
//! `resolv_run_resolution`, `resolv_process_responses`, `process_resolvers`,
//! `resolv_get_ip_from_response` and `resolv_check_response`. The hold rules
//! follow `server.c` (`snr_set_srv_down`, `srvrq_resolution_error_cb`).
//!
//! Query ids are unique per send. HAProxy keeps one id per resolution and
//! resends with it. A new id per send makes an answer to an older attempt
//! unusable, which is stricter.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::time::Instant;

use crate::config::{Config, ConfigError, Family, Network, SrvOptions};
use crate::name::Name;
use crate::rng::Rng;
use crate::validate::{self, Answers, Failure};
use crate::wire::{
    self, CLASS_IN, Message, RCODE_NOERROR, RCODE_NXDOMAIN, RCODE_REFUSED, RCODE_SERVFAIL, TYPE_A,
    TYPE_AAAA, TYPE_SRV,
};

/// Status of the last finished resolution (HAProxy `RSLV_STATUS_*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// Never finished.
    None,
    /// The last resolution returned usable records.
    Valid,
    /// NXDOMAIN.
    Nx,
    /// REFUSED.
    Refused,
    /// No nameserver answered in time.
    Timeout,
    /// Any other failure.
    Other,
}

/// Result of [`Resolvers::results`] for an address name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolution {
    /// Usable addresses, best first (family preference, then `resolve-net`,
    /// then response order). Empty when the hold period has expired.
    pub addrs: Vec<IpAddr>,
    /// Smallest TTL of the stored answer, if any. Informational: like HAProxy, it does not schedule.
    pub ttl: Option<u32>,
    /// Status of the last finished resolution.
    pub status: Status,
}

/// One server-template slot of an SRV name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Slot {
    /// Slot index, 0-based.
    pub index: usize,
    /// Target host name, when the slot is filled.
    pub target: Option<String>,
    /// Port from the SRV record. 0 when the slot is empty.
    pub port: u16,
    /// HAProxy weight mapped from the DNS weight (`(w + 255) / 256`). `None` with `ignore-weight`.
    pub weight: Option<u32>,
    /// Chosen address, when one is known and not a duplicate (`prevent-dup-ip`).
    pub addr: Option<IpAddr>,
}

/// Why [`Resolvers::on_datagram`] ignored a datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DropReason {
    /// Larger than `accepted_payload_size`.
    TooLarge,
    /// Shorter than a header, or the question section does not decode.
    Malformed,
    /// QR bit clear: a query, not a response.
    NotResponse,
    /// No outstanding query has this id. Outdated, or spoofed with a guessed id.
    UnknownId,
    /// The id matches, but the question does not. Treated as spoofed.
    QuestionMismatch,
    /// This nameserver already answered this query.
    Duplicate,
    /// The nameserver index is not configured.
    UnknownNameserver,
}

/// What [`Resolvers::on_datagram`] did with a datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Ignored, with the reason.
    Dropped(DropReason),
    /// A valid answer. The resolution finished.
    Valid,
    /// An error response for an outstanding query. It may still be
    /// superseded by another nameserver's valid answer or a later attempt.
    Failed(Failure),
}

/// Error from [`Resolvers::add_name`] or [`Resolvers::add_srv`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AddError {
    /// The name is not a valid domain name.
    BadName(String),
    /// The name is already registered with different options.
    Conflict(String),
    /// Zero slots for an SRV name.
    NoSlots,
}

/// Identity of a resolution: the name, and whether it is an SRV query.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Key {
    name: Name,
    srv: bool,
}

#[derive(Clone, Debug)]
struct AddrItem {
    addr: IpAddr,
    ttl: u32,
    last_seen: Instant,
}

#[derive(Clone, Debug)]
struct SrvItem {
    target: Name,
    port: u16,
    weight: u16,
    last_seen: Instant,
}

#[derive(Clone, Debug)]
struct ArItem {
    target: Name,
    addr: IpAddr,
    last_seen: Instant,
}

/// A server-template slot. `memory` survives a release, so the slot is
/// preferred again when its old target returns.
#[derive(Clone, Debug, Default)]
struct SlotState {
    assigned: Option<(Name, u16)>,
    memory: Option<(Name, u16)>,
}

#[derive(Debug)]
struct Entry {
    key: Key,
    family: Family,
    nets: Vec<Network>,
    /// Query type tried first: A or AAAA for addresses, SRV for SRV names.
    prefer_type: u16,
    /// Query type of the attempt in flight (or to send next).
    query_type: u16,
    query_id: Option<u16>,
    tries: u32,
    last_query: Option<Instant>,
    last_resolution: Option<Instant>,
    last_valid: Option<Instant>,
    responded: Vec<bool>,
    nb_responses: usize,
    last_failure: Option<Failure>,
    status: Status,
    addrs: Vec<AddrItem>,
    ignore_weight: bool,
    allow_dup_ip: bool,
    slots: Vec<SlotState>,
    srv_items: Vec<SrvItem>,
    ar_items: Vec<ArItem>,
    /// Created internally for an SRV target that has no additional address.
    auto_target: bool,
}

impl Entry {
    fn new(key: Key, family: Family, nets: Vec<Network>, prefer_type: u16) -> Entry {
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

/// The sans-IO resolver.
pub struct Resolvers<R: Rng> {
    cfg: Config,
    rng: R,
    entries: BTreeMap<Key, Entry>,
    /// Outstanding query id to its resolution.
    ids: BTreeMap<u16, Key>,
    /// Datagrams queued outside `poll` (query-type fallback), sent on the next `poll`.
    outbox: Vec<(usize, Vec<u8>)>,
}

/// Tries to draw an unused id this many times (HAProxy does the same).
const ID_TRIES: usize = 100;

fn other_family(qtype: u16) -> u16 {
    if qtype == TYPE_A { TYPE_AAAA } else { TYPE_A }
}

fn status_of(failure: Option<Failure>) -> Status {
    match failure {
        None => Status::Timeout,
        Some(Failure::Nx) => Status::Nx,
        Some(Failure::Refused) => Status::Refused,
        Some(_) => Status::Other,
    }
}

/// Ranks addresses like `resolv_get_ip_from_response`: the preferred family
/// scores 8, an address in a `resolve-net` network scores 4. The sort is stable,
/// so ties keep the response order.
fn rank(addrs: Vec<IpAddr>, family: Family, nets: &[Network]) -> Vec<IpAddr> {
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
fn ha_weight(dns_weight: u16) -> u32 {
    (dns_weight as u32).div_ceil(256)
}

impl<R: Rng> Resolvers<R> {
    /// Validates `config` and creates an empty resolver.
    pub fn new(config: Config, rng: R) -> Result<Resolvers<R>, ConfigError> {
        if !(512..=65_535).contains(&config.accepted_payload_size) {
            return Err(ConfigError::PayloadSize(config.accepted_payload_size));
        }
        if config.resolve_retries == 0 {
            return Err(ConfigError::NoRetries);
        }
        for (i, ns) in config.nameservers.iter().enumerate() {
            if config.nameservers[..i]
                .iter()
                .any(|other| other.name == ns.name)
            {
                return Err(ConfigError::DuplicateNameserver(ns.name.clone()));
            }
        }
        Ok(Resolvers {
            cfg: config,
            rng,
            entries: BTreeMap::new(),
            ids: BTreeMap::new(),
            outbox: Vec::new(),
        })
    }

    /// Registers a host name to resolve to addresses.
    ///
    /// Registering the same name again with the same options does nothing.
    pub fn add_name(
        &mut self,
        name: &str,
        family_prefer: Family,
        net_prefer: &[Network],
    ) -> Result<(), AddError> {
        let key = Key {
            name: parse_name(name)?,
            srv: false,
        };
        if let Some(existing) = self.entries.get_mut(&key) {
            if existing.family != family_prefer || existing.nets != net_prefer {
                return Err(AddError::Conflict(name.to_string()));
            }
            existing.auto_target = false;
            return Ok(());
        }
        let prefer = if family_prefer == Family::Ipv4 {
            TYPE_A
        } else {
            TYPE_AAAA
        };
        let entry = Entry::new(key.clone(), family_prefer, net_prefer.to_vec(), prefer);
        self.entries.insert(key, entry);
        Ok(())
    }

    /// Registers an SRV label (`_svc._tcp.example.com`) with `slots` server-template slots.
    pub fn add_srv(&mut self, name: &str, slots: usize, opts: SrvOptions) -> Result<(), AddError> {
        if slots == 0 {
            return Err(AddError::NoSlots);
        }
        let key = Key {
            name: parse_name(name)?,
            srv: true,
        };
        if self.entries.contains_key(&key) {
            return Err(AddError::Conflict(name.to_string()));
        }
        let mut entry = Entry::new(key.clone(), opts.family_prefer, opts.net_prefer, TYPE_SRV);
        entry.slots = vec![SlotState::default(); slots];
        entry.ignore_weight = opts.ignore_weight;
        entry.allow_dup_ip = opts.allow_dup_ip;
        self.entries.insert(key, entry);
        Ok(())
    }

    /// Returns query datagrams to send, each with its nameserver index.
    pub fn poll(&mut self, now: Instant) -> Vec<(usize, Vec<u8>)> {
        let keys: Vec<Key> = self.entries.keys().cloned().collect();
        for key in keys {
            // An earlier step may have removed this entry (see `gc_auto`).
            let Some(entry) = self.entries.get(&key) else {
                continue;
            };
            if entry.query_id.is_some() {
                self.poll_in_flight(&key, now);
            } else {
                self.poll_idle(&key, now);
            }
        }
        std::mem::take(&mut self.outbox)
    }

    /// Feeds one response datagram that arrived from nameserver `nameserver`.
    pub fn on_datagram(&mut self, nameserver: usize, bytes: &[u8], now: Instant) -> Verdict {
        if nameserver >= self.cfg.nameservers.len() {
            return Verdict::Dropped(DropReason::UnknownNameserver);
        }
        if bytes.len() > self.cfg.accepted_payload_size as usize {
            return Verdict::Dropped(DropReason::TooLarge);
        }
        let Ok((header, questions)) = Message::decode_questions(bytes) else {
            return Verdict::Dropped(DropReason::Malformed);
        };
        let Some(key) = self.ids.get(&header.id).cloned() else {
            return Verdict::Dropped(DropReason::UnknownId);
        };
        if !header.response {
            return Verdict::Dropped(DropReason::NotResponse);
        }
        let entry = self
            .entries
            .get_mut(&key)
            .expect("an outstanding id has an entry");
        // The question must be exactly the one we sent. A response that does
        // not match is dropped, not counted as an error, so a spoofed packet
        // cannot force a failure status.
        let question_ok = header.qdcount == 1
            && questions.len() == 1
            && questions[0].name == key.name
            && questions[0].qclass == CLASS_IN
            && questions[0].qtype == entry.query_type;
        if !question_ok {
            return Verdict::Dropped(DropReason::QuestionMismatch);
        }
        if entry.responded[nameserver] {
            return Verdict::Dropped(DropReason::Duplicate);
        }
        entry.responded[nameserver] = true;
        entry.nb_responses += 1;

        match self.classify(bytes, &header, &key) {
            Ok(answers) => {
                self.finish_valid(&key, answers, now);
                Verdict::Valid
            }
            Err(failure) => {
                if let Some(entry) = self.entries.get_mut(&key) {
                    entry.last_failure = Some(failure);
                }
                self.on_error_response(&key, now);
                Verdict::Failed(failure)
            }
        }
    }

    /// Current result of an address name. Unknown names give status `None` and no addresses.
    pub fn results(&self, name: &str) -> Resolution {
        let unknown = Resolution {
            addrs: Vec::new(),
            ttl: None,
            status: Status::None,
        };
        let Ok(name) = Name::parse(name) else {
            return unknown;
        };
        let key = Key { name, srv: false };
        match self.entries.get(&key) {
            None => unknown,
            Some(entry) => Resolution {
                addrs: rank(
                    entry.addrs.iter().map(|i| i.addr).collect(),
                    entry.family,
                    &entry.nets,
                ),
                ttl: entry.addrs.iter().map(|i| i.ttl).min(),
                status: entry.status,
            },
        }
    }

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
                    addr: None,
                });
                continue;
            };
            let weight = entry
                .srv_items
                .iter()
                .find(|i| &i.target == target && i.port == *port)
                .filter(|_| !entry.ignore_weight)
                .map(|i| ha_weight(i.weight));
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
                weight,
                addr,
            });
        }
        out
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

    // ---- internals -------------------------------------------------------------------

    /// Addresses of an address resolution, ranked, held as in [`Resolvers::results`].
    fn addrs_of(&self, name: &Name) -> Vec<IpAddr> {
        let key = Key {
            name: name.clone(),
            srv: false,
        };
        self.entries.get(&key).map_or_else(Vec::new, |e| {
            rank(e.addrs.iter().map(|i| i.addr).collect(), e.family, &e.nets)
        })
    }

    fn hold_for(&self, status: Status) -> std::time::Duration {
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
    fn send(&mut self, key: &Key, now: Instant) {
        let Some(id) = self.fresh_id() else {
            // No free id. The entry stays idle and the next poll tries again.
            if let Some(entry) = self.entries.get_mut(key) {
                entry.query_id = None;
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
    fn poll_idle(&mut self, key: &Key, now: Instant) {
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
    fn poll_in_flight(&mut self, key: &Key, now: Instant) {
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
        } else if entry.prefer_type == TYPE_SRV {
            entry.tries -= 1;
        } else {
            // Some answers came back and the preferred type is in use: switch family, no retry used.
            entry.query_type = other_family(entry.prefer_type);
        }
        self.send(key, now);
    }

    /// `resolv_process_responses` for a response that is not valid.
    fn on_error_response(&mut self, key: &Key, now: Instant) {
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
        if entry.prefer_type == TYPE_SRV {
            // SRV has no family fallback: wait for the retry timer.
            return;
        }
        // Address query: try the other family at once, without using a retry.
        if let Some(entry) = self.entries.get_mut(key) {
            entry.query_type = other_family(entry.prefer_type);
        }
        self.send(key, now);
    }

    /// Maps a response to records or to a failure. Order follows `resolv_validate_dns_response`.
    fn classify(&self, bytes: &[u8], header: &wire::Header, key: &Key) -> Result<Answers, Failure> {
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
    fn finish_valid(&mut self, key: &Key, answers: Answers, now: Instant) {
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
    fn report_error(&mut self, key: &Key, now: Instant, failure: Option<Failure>) {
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

    /// SRV answer handling: `resolv_srvrq` and `resolv_check_response` in HAProxy.
    fn apply_srv(&mut self, key: &Key, answers: Answers, now: Instant) {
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

    /// Removes internal target resolutions that no slot needs any more.
    fn gc_auto(&mut self) {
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

fn parse_name(name: &str) -> Result<Name, AddError> {
    Name::parse(name).map_err(|_| AddError::BadName(name.to_string()))
}
