//! What is known about every name, and the servers that live by it.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, Weak};
use std::time::Duration;

use super::{Target, Wanted};
use crate::lb::Server;
use uniproxy_rt::note;

pub(super) struct Table {
    targets: Vec<Wanted>,
    /// By the name of a server, and what it wants: its target, and which server of the target it is.
    index: HashMap<String, (usize, usize)>,
    state: Mutex<Vec<Entry>>,
    /// Another target has had its first lookup.
    answered: Condvar,
    /// A lookup out of turn has been asked for, and has not begun.
    hurried: Vec<AtomicBool>,
}

/// What is known about a target.
struct Entry {
    /// One for each of its servers.
    slots: Vec<Slot>,
    /// The first lookup is over, and the servers and the operator know the result.
    asked: bool,
    failing: bool,
    /// It has more addresses than servers, or not enough for servers that share none.
    crowded: bool,
}

#[derive(Default)]
struct Slot {
    known: Known,
    /// Weak: they belong to their pools.
    servers: Vec<Weak<Server>>,
}

/// What is known about one server.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Known {
    pub addrs: Vec<SocketAddr>,
    /// Its weight, if the name service says.
    pub weight: Option<u16>,
    /// The address is that of another server, until there is one more ([`Target::Apart`]).
    pub borrowed: bool,
}

/// The result of a lookup.
pub(super) enum Found {
    /// The addresses of the name.
    Addrs(Vec<SocketAddr>),
    /// What there is for each server of the target, and how many there are in all.
    Servers(Vec<Known>, usize),
    /// Nothing new: what is known stays.
    Nothing,
}

impl Table {
    /// Targets that differ only in the number of servers share the servers.
    pub fn new(targets: impl IntoIterator<Item = impl Into<Wanted>>) -> Table {
        let mut merged: Vec<Wanted> = Vec::new();
        for t in targets.into_iter().map(Into::into) {
            let same = |m: &&mut Wanted| m.wish == t.wish && match (&m.target, &t.target) {
                (Target::Each { host, port, .. }, Target::Each { host: h, port: p, .. }) => (host, port) == (h, p),
                (Target::Srv { name, .. }, Target::Srv { name: n, .. }) => name == n,
                (m, t) => m == t,
            };
            match (merged.iter_mut().find(same).map(|m| &mut m.target), &t.target) {
                (Some(Target::Each { most, .. } | Target::Srv { most, .. }), Target::Each { most: m, .. } | Target::Srv { most: m, .. }) => {
                    *most = (*most).max(*m);
                }
                (Some(_), _) => {}
                (None, _) => merged.push(t),
            }
        }
        let mut index = HashMap::new();
        let mut entries = Vec::new();
        for (i, target) in merged.iter().enumerate() {
            let (names, mark) = (target.target.servers(), target.mark());
            let slots = names.iter().map(|_| Slot::default()).collect();
            entries.push(Entry { slots, asked: false, failing: false, crowded: false });
            index.extend(names.into_iter().enumerate().map(|(k, name)| (name + &mark, (i, k))));
        }
        let hurried = merged.iter().map(|_| AtomicBool::new(false)).collect();
        Table { targets: merged, index, state: Mutex::new(entries), answered: Condvar::new(), hurried }
    }

    pub fn targets(&self) -> &[Wanted] {
        &self.targets
    }

    pub fn settle(&self, limit: Duration, matters: impl Fn(&Target) -> bool) {
        let matters: Vec<bool> = self.targets.iter().map(|t| matters(&t.target)).collect();
        let waiting = |s: &mut Vec<Entry>| s.iter().zip(&matters).any(|(e, matters)| *matters && !e.asked);
        drop(self.answered.wait_timeout_while(self.state(), limit, waiting));
    }

    /// The addresses of the server that the configuration has at `name`.
    pub fn addresses(&self, name: &str) -> Vec<SocketAddr> {
        let Some(&(i, k)) = self.index.get(name) else { return Vec::new() };
        self.state()[i].slots[k].known.addrs.clone()
    }

    /// Whether an address of target `i` is known.
    pub fn is_known(&self, i: usize) -> bool {
        self.state()[i].slots.iter().any(|s| !s.known.addrs.is_empty())
    }

    /// `server`, which nobody uses yet, gets the news about its name from now on. Returns the target.
    pub fn attach(&self, server: &Arc<Server>) -> Option<usize> {
        let &(i, k) = self.index.get(server.asked_as())?;
        let mut state = self.state();
        let slot = &mut state[i].slots[k];
        if server.is_placed() {
            tell(server, &slot.known, true);
        } else {
            server.begin_at(slot.known.addrs.clone());
            slot.known.weight.iter().for_each(|w| server.set_weight(*w));
        }
        slot.servers.push(Arc::downgrade(server));
        Some(i)
    }

    /// Whether nobody else has asked for a lookup of target `i` that has not begun yet.
    pub fn first_to_hurry(&self, i: usize) -> bool {
        !self.hurried[i].swap(true, Relaxed)
    }

    /// A lookup of target `i` begins.
    pub fn asking(&self, i: usize) {
        self.hurried[i].store(false, Relaxed);
    }

    /// Takes the result of a lookup of target `i`; `trouble` is why it failed. One lookup of a
    /// target at a time.
    pub fn learn(&self, i: usize, found: Found, trouble: Option<String>) {
        let (news, changes) = {
            let mut state = self.state();
            let entry = &mut state[i];
            let addresses = match &found {
                Found::Addrs(list) => list.len(),
                Found::Servers(_, all) => *all,
                Found::Nothing => 0,
            };
            let known = match found {
                Found::Addrs(list) => Some(match &self.targets[i].target {
                    Target::One { .. } => vec![Known { addrs: without_repeats(list), ..Known::default() }],
                    Target::Apart { servers, .. } => apart(&entry.slots, &without_repeats(list), servers),
                    _ => seat(&entry.slots, without_repeats(list)),
                }),
                Found::Servers(list, _) => Some(list),
                Found::Nothing => None,
            };
            let mut changes = Vec::new();
            for (slot, known) in entry.slots.iter_mut().zip(known.into_iter().flatten()) {
                if slot.known != known {
                    let new_weight = slot.known.weight != known.weight;
                    slot.known = known;
                    slot.servers.retain(|s| s.upgrade().is_some_and(|s| !s.is_gone()));
                    changes.extend(slot.servers.iter().filter_map(Weak::upgrade).map(|s| (s, slot.known.clone(), new_weight)));
                } else if !known.addrs.is_empty() {
                    // The operator may have given a server another address since the last answer.
                    let elsewhere = |s: &Arc<Server>| s.addr().inet().is_some_and(|at| !known.addrs.contains(&at));
                    changes.extend(slot.servers.iter().filter_map(Weak::upgrade).filter(elsewhere).map(|s| (s, known.clone(), false)));
                }
            }
            (entry.news(&self.targets[i].target, addresses, trouble), changes)
        };
        // Without the lock: writing to the log may take long.
        for line in news {
            note!("{line}");
        }
        for (server, known, new_weight) in changes {
            tell(&server, &known, new_weight);
        }
        let first = !std::mem::replace(&mut self.state()[i].asked, true);
        if first {
            self.answered.notify_all();
        }
    }

    fn state(&self) -> MutexGuard<'_, Vec<Entry>> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }
}

/// Only a weight that is new is set: the operator may have changed it since.
fn tell(server: &Server, known: &Known, new_weight: bool) {
    server.move_to(known.addrs.clone());
    if let (Some(w), true) = (known.weight, new_weight) {
        server.set_weight(w);
    }
}

impl Entry {
    /// What the operator should know after a lookup.
    fn news(&mut self, target: &Target, addresses: usize, trouble: Option<String>) -> Vec<String> {
        let host = target.host();
        let mut news = Vec::new();
        let first = self.slots.iter().find_map(|s| s.known.addrs.first());
        let was_failing = std::mem::replace(&mut self.failing, trouble.is_some());
        match (trouble, first) {
            (Some(why), first) if !was_failing => {
                let then = match first {
                    Some(a) => format!("still using {}", a.ip()),
                    None => "its servers get no requests until it is".into(),
                };
                news.push(format!("the name {host} is not found ({why}): {then}"));
            }
            (None, Some(a)) if was_failing => news.push(format!("the name {host} is found again: {}", a.ip())),
            _ => {}
        }
        let n = self.slots.len();
        let without = self.slots.iter().filter(|s| s.known.addrs.is_empty()).count();
        let crowded = match target {
            Target::One { .. } => false,
            Target::Each { .. } | Target::Srv { .. } => addresses > n,
            Target::Apart { .. } => addresses > 0 && without > 0,
        };
        if crowded && !self.crowded {
            news.push(match target {
                Target::Apart { .. } => format!("the name {host} has {addresses} addresses for {n} servers that share none: {without} of them get no requests"),
                _ => format!("the name {host} has {addresses} servers, and only {n} of them get requests: raise replicas"),
            });
        }
        self.crowded = crowded;
        news
    }
}

fn without_repeats(mut list: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let mut seen = HashSet::new();
    list.retain(|a| seen.insert(*a));
    list
}

/// Gives each address a server. An address that has one keeps it, whatever the order of the
/// answer: clients that stick to a server stay with it.
fn seat(slots: &[Slot], list: Vec<SocketAddr>) -> Vec<Known> {
    let mut seats: Vec<Option<SocketAddr>> =
        slots.iter().map(|s| s.known.addrs.first().copied().filter(|a| list.contains(a))).collect();
    let taken: HashSet<SocketAddr> = seats.iter().flatten().copied().collect();
    let mut new = list.into_iter().filter(|a| !taken.contains(a));
    for seat in seats.iter_mut().filter(|s| s.is_none()) {
        *seat = new.next();
    }
    seats.into_iter().map(|a| Known { addrs: a.into_iter().collect(), ..Known::default() }).collect()
}

/// Gives each of `servers` an address of its own, as [`seat`] does. Of those that are left without one, who may
/// share has that of another server.
fn apart(slots: &[Slot], list: &[SocketAddr], servers: &[(u16, bool)]) -> Vec<Known> {
    let list: Vec<IpAddr> = list.iter().map(SocketAddr::ip).collect();
    let before: Vec<Option<IpAddr>> = slots.iter().map(|s| s.known.addrs.first().map(SocketAddr::ip).filter(|a| list.contains(a))).collect();
    let mut taken = HashSet::new();
    // (Of two that share one, whoever had it first keeps it.)
    let mut seats: Vec<Option<IpAddr>> = before.iter().zip(slots).map(|(a, s)| a.filter(|a| !s.known.borrowed && taken.insert(*a))).collect();
    let mut free = list.iter().copied().filter(|a| !taken.contains(a));
    for seat in seats.iter_mut().filter(|s| s.is_none()) {
        *seat = free.next();
    }
    let shared = |k: usize| before[k].or(list.first().copied());
    let known = |(k, (seat, (port, may_share))): (usize, (Option<IpAddr>, &(u16, bool)))| {
        let ip = seat.or_else(|| shared(k).filter(|_| *may_share));
        Known { addrs: ip.map(|ip| SocketAddr::new(ip, *port)).into_iter().collect(), weight: None, borrowed: seat.is_none() && ip.is_some() }
    };
    seats.into_iter().zip(servers).enumerate().map(known).collect()
}
