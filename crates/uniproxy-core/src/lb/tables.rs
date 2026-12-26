//! The hash tables of `hash-type map-based` and `consistent`. A pool has one, which all threads share
//! and which is built once for each change of its servers.
//!
//! A large one takes many milliseconds. It is built beside the event loops; until it is there requests
//! go by the one before, past the servers that are no longer to be used, and a server that is new or back
//! gets its share a little later. While servers change all the time, one is built after the other with
//! a rest in between.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::{Acquire, Relaxed, Release}};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use super::hashed::{HashMethod, HashOptions, node_key};
use super::server::{Server, monotonic_ms};
use crate::hashing::{BE_WEIGHT_SCALE, ChashRing, MapTable, gcd};

/// More steps than that are not done in an event loop: about half a millisecond.
const LARGE: u64 = 1 << 18;
/// After a large table a rest of so many times what it has taken, and not more than this.
const REST: u64 = 20;
const LONGEST_REST_MS: u64 = 1000;

/// What a table is made from: the number of each server, and its weight there; 0: it is not in use.
type Key = Box<[(u64, u16)]>;

struct Built {
    key: Key,
    table: Kind,
}

enum Kind {
    Map(MapTable),
    Ring(ChashRing),
}

impl Built {
    /// The first server at or after the slot (or ring point) of `hash` that `may` have the request; by
    /// its place in the key.
    fn pick(&self, hash: u32, may: impl Fn(usize) -> bool) -> Option<usize> {
        match &self.table {
            Kind::Map(m) => {
                let slots = m.slots();
                if slots.is_empty() {
                    return None;
                }
                // Stepping on in slot order keeps the second choice fixed for the same key.
                let (before, after) = slots.split_at(hash as usize % slots.len());
                after.iter().chain(before).copied().find(|&s| may(s))
            }
            Kind::Ring(r) => r.pick_where(hash, may),
        }
    }
}

/// How many steps the table of servers with these weights takes, more or less.
fn cost(method: HashMethod, weights: impl Iterator<Item = u16> + Clone) -> u64 {
    let total: u64 = weights.clone().map(u64::from).sum();
    match method {
        HashMethod::Rendezvous => 0,
        HashMethod::MapBased => {
            let common = weights.clone().fold(0, |g, w| gcd(g, u32::from(w))).max(1);
            total / u64::from(common) * weights.count() as u64
        }
        // They are sorted.
        HashMethod::Consistent => total * u64::from(BE_WEIGHT_SCALE) * 16,
    }
}

/// The effective weight, which grows with `slowstart` at every moment, in so many `steps`: each of them
/// costs a new table.
fn weight_in(steps: u16, s: &Server) -> u16 {
    let (now, full) = (s.effective_weight(), s.weight());
    let step = (full / steps).max(1);
    if now >= full { full } else { (now / step * step).max(1).min(now) }
}

struct Plan {
    method: HashMethod,
    key: Key,
    /// By these numbers the servers have their points on the ring, see [`node_key`]. An address that changes
    /// while the proxy runs moves none of them before the next table.
    names: Vec<u64>,
    /// Those of the servers that are not in use too: HAProxy's map divides by what is common to all.
    weights: Vec<u16>,
}

impl Plan {
    fn is_large(&self) -> bool {
        cost(self.method, self.key.iter().map(|(_, weight)| *weight)) > LARGE
    }

    fn build(self) -> Built {
        let in_use: Vec<bool> = self.key.iter().map(|(_, weight)| *weight > 0).collect();
        let table = match self.method {
            HashMethod::MapBased => Kind::Map(MapTable::build(&self.weights, &in_use)),
            HashMethod::Consistent | HashMethod::Rendezvous => {
                let ring: Vec<(u64, u16)> = self.names.iter().copied().zip(self.weights.iter().copied()).collect();
                Kind::Ring(ChashRing::build(&ring, &in_use))
            }
        };
        Built { key: self.key, table }
    }
}

/// The table of a pool.
#[derive(Default)]
pub(super) struct Tables {
    now: Mutex<Option<Arc<Built>>>,
    /// Changes with `now`.
    version: AtomicU64,
    /// One is being built beside the event loops.
    busy: AtomicBool,
    rests_until_ms: AtomicU64,
    built: AtomicUsize,
}

impl Tables {
    /// How many there have been.
    pub(super) fn built(&self) -> usize {
        self.built.load(Relaxed)
    }

    fn lock(&self) -> MutexGuard<'_, Option<Arc<Built>>> {
        self.now.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether a large table may be begun.
    fn is_free(&self) -> bool {
        !self.busy.load(Acquire) && monotonic_ms() >= self.rests_until_ms.load(Relaxed)
    }

    fn put(&self, now: &mut Option<Arc<Built>>, table: Built) -> Arc<Built> {
        let table = Arc::new(table);
        *now = Some(table.clone());
        self.built.fetch_add(1, Relaxed);
        self.version.fetch_add(1, Release);
        table
    }

    /// The table for `plan`, or, while that is being built, the one before.
    fn get(self: &Arc<Self>, plan: Plan) -> Arc<Built> {
        let mut now = self.lock();
        let before = match &*now {
            Some(table) if table.key == plan.key => return table.clone(),
            // Under the lock: the others need the same, and it does not take long.
            Some(_) if !plan.is_large() => return self.put(&mut now, plan.build()),
            // Nobody serves yet: a pool gets its first table when it is made.
            None => return self.put(&mut now, plan.build()),
            Some(before) => before.clone(),
        };
        drop(now);
        if self.is_free() && !self.busy.swap(true, Acquire) {
            let job = Job(self.clone());
            uniproxy_rt::in_background(move || job.run(plan));
        }
        before
    }
}

/// The building of a large table. When it is over, or cannot be done, the next one may begin.
struct Job(Arc<Tables>);

impl Job {
    fn run(self, plan: Plan) {
        let started = Instant::now();
        let table = plan.build();
        let rest = (started.elapsed().as_millis() as u64 * REST).min(LONGEST_REST_MS);
        self.0.rests_until_ms.store(monotonic_ms() + rest, Relaxed);
        let mut now = self.0.lock();
        self.0.put(&mut now, table);
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        self.0.busy.store(false, Release);
    }
}

/// What one picker has of the table: which one it is, and whether it is still right.
#[derive(Default)]
pub(super) struct Table {
    built: Option<Arc<Built>>,
    /// Where each server of the table is in the list of the picker, if the two are not the same.
    places: Option<Vec<usize>>,
    /// The weight in the table of each server of the picker's list. Compared on every pick.
    weights: Vec<u16>,
    steps: u16,
    version: u64,
}

/// A server that is not in the list any more.
const NOWHERE: usize = usize::MAX;

impl Table {
    /// The servers are others, or in other places.
    pub(super) fn forget(&mut self) {
        self.built = None;
    }

    /// Brings the table in line with `tier` (the usable servers of the tier in use) and the
    /// current weights, if there is a newer one.
    pub(super) fn sync(&mut self, tables: &Arc<Tables>, options: HashOptions, servers: &[Arc<Server>], tier: &[bool]) {
        let method = options.method;
        let wanted = |steps| servers.iter().zip(tier).map(move |(s, &t)| if t { weight_in(steps, s) } else { 0 });
        if self.built.is_some() {
            if self.weights.iter().copied().eq(wanted(self.steps)) {
                return;
            }
            // The next one is on its way.
            if self.version == tables.version.load(Acquire) && !tables.is_free() {
                return;
            }
        }
        // Fewer steps for a large table: those that a slowstart has more are not worth it.
        let is_large = cost(method, servers.iter().map(|s| s.weight())) > LARGE;
        self.steps = if is_large { 4 } else { 16 };
        let plan = Plan {
            method,
            key: servers.iter().map(|s| s.number()).zip(wanted(self.steps)).collect(),
            names: servers.iter().map(|s| node_key(s, options.key)).collect(),
            weights: servers.iter().map(|s| weight_in(self.steps, s)).collect(),
        };
        self.version = tables.version.load(Acquire);
        self.take(tables.get(plan), servers);
    }

    fn take(&mut self, table: Arc<Built>, servers: &[Arc<Server>]) {
        self.weights.clear();
        if table.key.iter().map(|(number, _)| *number).eq(servers.iter().map(|s| s.number())) {
            self.places = None;
            self.weights.extend(table.key.iter().map(|(_, weight)| *weight));
        } else {
            let at: HashMap<u64, usize> = servers.iter().enumerate().map(|(at, s)| (s.number(), at)).collect();
            self.weights.resize(servers.len(), 0);
            let places = table.key.iter().map(|(number, weight)| {
                let place = at.get(number).copied().unwrap_or(NOWHERE);
                if let Some(known) = self.weights.get_mut(place) {
                    *known = *weight;
                }
                place
            });
            self.places = Some(places.collect());
        }
        self.built = Some(table);
    }

    /// The first eligible server at or after the slot (or ring point) of `hash`. `None`: the table is
    /// out of date, and has none of them.
    pub(super) fn pick(&self, elig: &[bool], hash: u32) -> Option<usize> {
        let place = |at: usize| match &self.places {
            None => at,
            Some(places) => places.get(at).copied().unwrap_or(NOWHERE),
        };
        let may = |at| elig.get(place(at)).copied().unwrap_or(false);
        self.built.as_ref()?.pick(hash, may).map(place)
    }
}
