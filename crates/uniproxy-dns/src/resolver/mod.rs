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

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::Instant;
use crate::name::Name;
use crate::rng::Rng;
use self::answers::rank;
use crate::config::{Accept, Config, ConfigError, Family, Network, SrvOptions};
use crate::validate::Failure;
use crate::wire::{CLASS_IN, Message, TYPE_A, TYPE_AAAA, TYPE_SRV};

mod answers;
mod entry;
mod slots;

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
    /// The weight in the SRV record. `None` with `ignore-weight`.
    pub dns_weight: Option<u16>,
    /// Chosen address, when one is known and not a duplicate (`prevent-dup-ip`).
    pub addr: Option<IpAddr>,
}

/// Why [`Resolvers::on_datagram`] ignored a datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DropReason {
    /// Larger than `accepted_payload_size`.
    TooLarge,
    /// Shorter than a header, the question section does not decode, or OPCODE is not QUERY.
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
        let prefer = self.cfg.accept.first(family_prefer);
        let entry = Entry::new(key.clone(), family_prefer, net_prefer.to_vec(), prefer);
        self.entries.insert(key, entry);
        Ok(())
    }

    /// Asks only for addresses of these families from now on; those of others do not count any more.
    pub fn accept(&mut self, accept: Accept) {
        if self.cfg.accept == accept {
            return;
        }
        self.cfg.accept = accept;
        for entry in self.entries.values_mut() {
            if !entry.key.srv {
                entry.prefer_type = accept.first(entry.family);
            }
            // The answer that is known may be of the wrong kind: ask again at the next turn. (A query
            // that is on its way goes on as it began.)
            entry.last_resolution = None;
            entry.ar_items.retain(|a| accept.takes(&a.addr));
        }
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
        let due = |e: &Entry| e.due(&self.cfg).is_none_or(|at| at <= now);
        let keys: Vec<Key> = self.entries.iter().filter(|(_, e)| due(e)).map(|(k, _)| k.clone()).collect();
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

    /// When [`Resolvers::poll`] has something to do next. `None`: there are no names.
    pub fn next_due(&self) -> Option<Instant> {
        self.entries.values().map(|e| e.due(&self.cfg)).min().map(|due| due.unwrap_or_else(Instant::now))
    }

    /// Resolves an address name (or with `srv`, an SRV name and its targets) at the next
    /// `poll` instead of at its next turn, unless it is being resolved already.
    pub fn hurry(&mut self, name: &str, srv: bool) {
        let Ok(name) = Name::parse(name) else { return };
        for entry in self.entries.values_mut() {
            if entry.key == (Key { name: name.clone(), srv }) || srv && entry.auto_target {
                entry.last_resolution = None;
            }
        }
    }

    /// Whether every name has been resolved once, or has failed to.
    pub fn is_settled(&self) -> bool {
        self.entries.values().all(|e| e.status != Status::None)
    }

    /// Feeds one response datagram that arrived from nameserver `nameserver`.
    pub fn on_datagram(&mut self, nameserver: usize, bytes: &[u8], now: Instant) -> Verdict {
        if nameserver >= self.cfg.nameservers.len() {
            return Verdict::Dropped(DropReason::UnknownNameserver);
        }
        if bytes.len() > self.cfg.accepted_payload_size as usize {
            return Verdict::Dropped(DropReason::TooLarge);
        }
        self.on_message(nameserver, bytes, now)
    }

    /// Feeds a response that came over a stream, where the size of a datagram is no limit.
    pub fn on_message(&mut self, nameserver: usize, bytes: &[u8], now: Instant) -> Verdict {
        if nameserver >= self.cfg.nameservers.len() {
            return Verdict::Dropped(DropReason::UnknownNameserver);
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
        // Our queries are standard queries (OPCODE 0). Anything else is not an answer to them.
        if header.opcode != 0 {
            return Verdict::Dropped(DropReason::Malformed);
        }
        let Some(entry) = self.entries.get_mut(&key) else {
            // The resolution is gone and so is the id that pointed at it.
            self.ids.remove(&header.id);
            return Verdict::Dropped(DropReason::UnknownId);
        };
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
                    entry.addrs.iter().map(|i| i.addr).filter(|a| self.cfg.accept.takes(a)).collect(),
                    entry.family,
                    &entry.nets,
                ),
                ttl: entry.addrs.iter().map(|i| i.ttl).min(),
                status: entry.status,
            },
        }
    }
}

fn parse_name(name: &str) -> Result<Name, AddError> {
    Name::parse(name).map_err(|_| AddError::BadName(name.to_string()))
}
