//! One machine of the network with all of its sets of addresses. It decides when each of them takes part
//! at all, does what the state machines ask for, and keeps the addresses of a master on its interface.
//!
//! An address is put on the interface for a few seconds only, and that is renewed all the time. So the
//! system takes it away by itself when this process has died or hangs: otherwise a machine that is no
//! longer the master would go on answering for the address.

use std::io;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use crate::limit::{Few, Seldom};
use crate::machine::{Machine, Phase, Settings, Step, Why};
use crate::neighbour::{AGAIN, ROUNDS};
use crate::packet::{self, Envelope, Sum};

/// An address that the machines share, with the length of its network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Shared {
    pub ip: IpAddr,
    pub prefix: u8,
}

/// A set of addresses that move together, as it is configured.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    pub name: String,
    pub interface: String,
    pub id: u8,
    /// All of one family, and at least one.
    pub addresses: Vec<Shared>,
    pub settings: Settings,
    /// Who is spoken with; empty: the group of the protocol.
    pub peers: Vec<IpAddr>,
    /// For how long there may be nobody here who serves.
    pub down_after: Duration,
}

impl Section {
    pub fn is_v6(&self) -> bool {
        self.addresses.first().is_some_and(|a| a.ip.is_ipv6())
    }

    fn is_same_router(&self, other: &Section) -> bool {
        (self.id, &self.interface, self.is_v6()) == (other.id, &other.interface, other.is_v6())
    }

    fn ips(&self) -> impl Iterator<Item = IpAddr> + Clone {
        self.addresses.iter().map(|a| a.ip)
    }
}

/// An interface as it is now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Look {
    /// It can carry packets.
    pub up: bool,
    /// The address that this machine has on it for itself, from which it speaks.
    pub own: Option<IpAddr>,
}

/// The network and the system around a [`Node`].
pub trait World {
    /// How the interface is. `shared`: addresses that are not this machine's own.
    fn look(&mut self, interface: &str, v6: bool, shared: &[IpAddr]) -> io::Result<Look>;
    /// Sends a message of the protocol, from the address of the last look.
    fn send(&mut self, interface: &str, to: IpAddr, message: &[u8]) -> io::Result<()>;
    /// The interface has the address for so many seconds from now on, whether it has had it before or not.
    fn put(&mut self, interface: &str, address: Shared, seconds: u32) -> io::Result<()>;
    /// It does not have it. (No error if it has not had it.)
    fn remove(&mut self, interface: &str, address: Shared) -> io::Result<()>;
    /// The machines around hear that the address is here.
    fn announce(&mut self, interface: &str, ip: IpAddr) -> io::Result<()>;
    /// For the operator.
    fn say(&mut self, line: String);
}

/// The master that was heard last.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Heard {
    pub from: IpAddr,
    pub priority: u8,
}

/// How a section is doing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub section: Section,
    pub phase: Phase,
    /// Why, and since when.
    pub why: String,
    pub since: Instant,
    pub master: Option<Heard>,
    /// How often it has become the master.
    pub taken: u64,
    pub sent: u64,
    pub received: u64,
    /// Packets for its id that broke a rule.
    pub refused: u64,
}

/// What can go wrong again and again.
#[derive(Debug, Clone, Copy)]
enum Trouble {
    Packet,
    Stranger,
    OtherAddresses,
    SecondOwner,
    Send,
    Renew,
    Remove,
    Announce,
}

/// How often the interfaces are looked at.
const LOOK: Duration = Duration::from_secs(1);
/// How often an address may fail to be renewed before it is given up.
const RENEWALS: u32 = 3;

#[derive(Debug)]
struct Router {
    section: Section,
    machine: Machine,
    /// The address that it speaks from.
    own: Option<IpAddr>,
    /// Since when the interface is of no use.
    cut: Option<(Instant, String)>,
    look: Instant,
    /// The addresses are on the interface; when they are to be renewed, and how often that has failed.
    held: Option<(Instant, u32)>,
    /// The next round of telling the machines around, and when it is due. After [`ROUNDS`] they are
    /// told [`AGAIN`] from time to time.
    round: Option<(usize, Instant)>,
    sum: Sum,
    master: Option<Heard>,
    why: String,
    since: Instant,
    changes: Few,
    troubles: [Seldom; 8],
    taken: u64,
    sent: u64,
    received: u64,
    refused: u64,
}

/// All sections of this machine.
#[derive(Debug, Default)]
pub struct Node {
    routers: Vec<Router>,
    /// Somebody has served since the start: before that no section takes part.
    served: bool,
    /// Since when nobody serves any more.
    idle: Option<Instant>,
    leaving: bool,
    /// Something of the reports has changed.
    news: bool,
}

impl Router {
    fn new(section: Section, now: Instant, world: &mut dyn World) -> Router {
        let machine = Machine::new(section.settings.clone());
        let mut router = Router {
            section,
            machine,
            own: None,
            cut: None,
            look: now,
            held: None,
            round: None,
            sum: Sum::default(),
            master: None,
            why: "it has not begun yet".into(),
            since: now,
            changes: Few::new(now),
            troubles: Default::default(),
            taken: 0,
            sent: 0,
            received: 0,
            refused: 0,
        };
        // A process before this one may have died with them.
        router.release(now, world);
        router
    }

    fn trouble(&mut self, now: Instant, world: &mut dyn World, what: Trouble, line: impl FnOnce() -> String) {
        if let Some(untold) = self.troubles[what as usize].may(now) {
            let more = if untold > 0 { format!(" (and {untold} times more since this was last told)") } else { String::new() };
            world.say(format!("vrrp {}: {}{more}", self.section.name, line()));
        }
    }

    /// Something has changed, which everybody wants to know.
    fn now(&mut self, now: Instant, world: &mut dyn World, what: &str, why: String) {
        if let Some(untold) = self.changes.may(now) {
            let more = if untold > 0 { format!(" ({untold} changes before this one are not told)") } else { String::new() };
            world.say(format!("vrrp {}: {what}: {why}{more}", self.section.name));
        }
        (self.why, self.since) = (why, now);
    }

    /// How long the interface keeps an address that is not renewed: longer than others wait before they
    /// take it, and not much longer. In whole seconds, as the system counts.
    fn lifetime(&self) -> u32 {
        (self.renewal() * 4).as_secs_f64().ceil() as u32 + 1
    }

    fn renewal(&self) -> Duration {
        self.section.settings.every.time().max(Duration::from_secs(1))
    }

    fn put(&mut self, world: &mut dyn World) -> Result<(), (Shared, io::Error)> {
        let seconds = self.lifetime();
        self.section.addresses.iter().try_for_each(|a| world.put(&self.section.interface, *a, seconds).map_err(|e| (*a, e)))
    }

    fn remove(&mut self, now: Instant, world: &mut dyn World, addresses: &[Shared]) {
        for a in addresses {
            if let Err(e) = world.remove(&self.section.interface, *a) {
                let line = format!("{} cannot be taken off {}: {e}", a.ip, self.section.interface);
                self.trouble(now, world, Trouble::Remove, || line);
            }
        }
    }

    fn advertise(&mut self, now: Instant, world: &mut dyn World, priority: u8) {
        let Some(own) = self.own else { return };
        let v6 = self.section.is_v6();
        let group = [packet::group(v6)];
        let to = if self.section.peers.is_empty() { &group[..] } else { &self.section.peers };
        let mut failed = None;
        for to in to {
            let message = packet::build(self.section.id, priority, self.section.settings.every, self.section.ips(), own, *to, self.sum);
            match world.send(&self.section.interface, *to, &message) {
                Ok(()) => self.sent += 1,
                Err(e) => failed = Some(format!("the others cannot be told that this is the master ({to}: {e})")),
            }
        }
        if let Some(line) = failed {
            self.trouble(now, world, Trouble::Send, || line);
        }
    }

    /// Does what the state machine asks for. Whether something has changed.
    fn act(&mut self, now: Instant, world: &mut dyn World, steps: Vec<Step>) -> bool {
        let mut changed = false;
        for step in steps {
            match step {
                Step::Take => {
                    if let Err((a, e)) = self.put(world) {
                        // Nobody has heard yet that this is the master.
                        let _ = self.machine.stop();
                        self.release(now, world);
                        let why = format!("{} cannot be put on {}: {e}", a.ip, self.section.interface);
                        self.give_up(now, world, why);
                        return true;
                    }
                    self.held = Some((now + self.renewal(), 0));
                    self.taken += 1;
                }
                Step::Release => self.release(now, world),
                Step::Advertise(priority) => self.advertise(now, world, priority),
                Step::Announce => {
                    // (Not from the beginning if it is being told already.)
                    if self.round.is_none_or(|(round, _)| round == ROUNDS.len()) {
                        self.round = Some((0, now));
                    }
                }
                Step::Now(phase, why) => {
                    changed = true;
                    if phase != Phase::Backup || why == Why::Started {
                        self.master = None;
                    }
                    let what = match phase {
                        Phase::Master => "is the master now",
                        Phase::Backup => "stands by",
                        Phase::Initialize => "takes no part",
                    };
                    self.now(now, world, what, words(why));
                }
            }
        }
        changed
    }

    /// It takes no part until the interface has been looked at again.
    fn give_up(&mut self, now: Instant, world: &mut dyn World, why: String) {
        self.cut = Some((now, why.clone()));
        self.now(now, world, "takes no part", why);
    }

    /// Stops the state machine for a reason that it does not know.
    fn stop(&mut self, now: Instant, world: &mut dyn World) {
        let steps = self.machine.stop().into_iter().filter(|s| !matches!(s, Step::Now(..))).collect();
        self.act(now, world, steps);
    }

    fn release(&mut self, now: Instant, world: &mut dyn World) {
        self.held = None;
        self.round = None;
        self.remove(now, world, &self.section.addresses.clone());
    }

    /// Looks at the interface when it is time to.
    fn look(&mut self, now: Instant, world: &mut dyn World, shared: &[IpAddr]) {
        if now < self.look {
            return;
        }
        self.look = now + LOOK;
        let v6 = self.section.is_v6();
        let interface = &self.section.interface;
        let trouble = match world.look(interface, v6, shared) {
            Err(e) => Some(format!("{interface}: {e}")),
            Ok(Look { up: false, .. }) => Some(format!("{interface} is down")),
            Ok(Look { own: None, .. }) => Some(format!("{interface} has no {} of its own to speak from", if v6 { "link-local address" } else { "IPv4 address" })),
            Ok(Look { own, .. }) => {
                self.own = own;
                None
            }
        };
        let was = self.cut.take();
        if trouble.is_none() && was.is_some() && self.held.is_some() {
            // The switch may have forgotten who is where.
            self.round = Some((0, now));
        }
        self.cut = trouble.map(|why| (was.map_or(now, |(since, _)| since), why));
    }

    /// Whether it may take part, and if not, why.
    fn fit(&self, now: Instant, idle: Option<Instant>) -> Result<(), String> {
        let long = |since: Instant, limit: Duration| now.saturating_duration_since(since) >= limit;
        let phase = self.machine.phase();
        // A master stays one as long as the others do not take over either.
        if let Some((since, why)) = &self.cut
            && (phase != Phase::Master || long(*since, self.machine.own_patience()))
        {
            return Err(why.clone());
        }
        match idle {
            Some(since) if phase == Phase::Initialize || long(since, self.section.down_after) => Err("there is no worker that serves".into()),
            _ => Ok(()),
        }
    }

    /// Everything that is due. Whether something has changed.
    fn run(&mut self, now: Instant, world: &mut dyn World, idle: Option<Instant>, leaving: bool) -> bool {
        let mut changed = false;
        match self.fit(now, idle) {
            Err(why) => {
                if self.machine.phase() != Phase::Initialize {
                    self.stop(now, world);
                    self.now(now, world, "takes no part", why);
                    changed = true;
                } else if self.why != why && !leaving {
                    // It has not taken part before; the operator hears what it waits for.
                    self.now(now, world, "takes no part", why);
                    changed = true;
                }
            }
            Ok(()) if !leaving => {
                let steps = self.machine.start(now);
                changed |= self.act(now, world, steps);
            }
            Ok(()) => {}
        }
        let steps = self.machine.tick(now);
        changed |= self.act(now, world, steps);
        self.renew(now, world);
        self.tell(now, world);
        changed
    }

    /// Keeps the addresses on the interface.
    fn renew(&mut self, now: Instant, world: &mut dyn World) {
        let Some((_, failed)) = self.held.filter(|(at, _)| now >= *at) else { return };
        let next = now + self.renewal();
        let Err((a, e)) = self.put(world) else {
            self.held = Some((next, 0));
            return;
        };
        self.held = Some((next, failed + 1));
        let line = format!("{} cannot be kept on {}: {e}", a.ip, self.section.interface);
        if failed + 1 >= RENEWALS {
            self.stop(now, world);
            self.give_up(now, world, line);
        } else {
            self.trouble(now, world, Trouble::Renew, || line);
        }
    }

    /// Tells the machines around where the addresses are, when it is time to.
    fn tell(&mut self, now: Instant, world: &mut dyn World) {
        let Some((round, _)) = self.round.filter(|(_, due)| now >= *due) else { return };
        let next = (round + 1).min(ROUNDS.len());
        self.round = Some((next, now + ROUNDS.get(next).copied().unwrap_or(AGAIN)));
        let told = self.section.ips().filter_map(|ip| world.announce(&self.section.interface, ip).err()).last();
        if let Some(e) = told {
            self.trouble(now, world, Trouble::Announce, || format!("the machines around cannot be told that the addresses are here: {e}"));
        }
    }

    fn next(&self) -> Instant {
        let round = self.round.map(|(_, due)| due);
        let held = self.held.map(|(at, _)| at);
        [self.machine.next(), round, held].into_iter().flatten().fold(self.look, Instant::min)
    }

    /// A packet for its id. Whether something has changed.
    fn receive(&mut self, now: Instant, world: &mut dyn World, envelope: &Envelope, message: &[u8]) -> bool {
        // (Without an address of its own it takes no part.)
        let Some(own) = self.own.filter(|own| *own != envelope.from) else { return false };
        let from = envelope.from;
        let is_for_us = if self.section.peers.is_empty() {
            envelope.to == packet::group(self.section.is_v6())
        } else {
            self.section.peers.contains(&from) && !envelope.to.is_multicast()
        };
        if !is_for_us {
            self.refused += 1;
            let line = if self.section.peers.is_empty() {
                format!("{from} speaks to this machine alone: it is not listened to, for this section has no peers")
            } else {
                format!("{from} speaks for the same id, and is not listened to: it is none of the peers, or speaks to everybody")
            };
            self.trouble(now, world, Trouble::Stranger, || line);
            return false;
        }
        let advert = match packet::parse(message, envelope) {
            Ok(advert) => advert,
            Err(bad) => {
                self.refused += 1;
                self.trouble(now, world, Trouble::Packet, || format!("a packet of {from} is not taken: {bad}"));
                return false;
            }
        };
        self.received += 1;
        if self.machine.is_deaf() {
            self.trouble(now, world, Trouble::SecondOwner, || format!("{from} (priority {}) wants to be the master of addresses that belong to this machine (priority 255)", advert.priority));
            return false;
        }
        self.sum = advert.sum;
        if advert.priority > 0 && !advert.names(self.section.ips()) {
            self.trouble(now, world, Trouble::OtherAddresses, || format!("{from} has other addresses in its configuration for the same id"));
        }
        let steps = self.machine.hear(now, own, from, &advert);
        let changed = self.act(now, world, steps);
        if self.machine.phase() == Phase::Backup {
            let master = (advert.priority > 0).then_some(Heard { from, priority: advert.priority });
            let new = self.master != master;
            self.master = master;
            return changed || new;
        }
        changed
    }

    /// The same router with a new configuration. Whether an address was taken off the interface.
    fn change(&mut self, section: Section, now: Instant, world: &mut dyn World) -> bool {
        let gone: Vec<Shared> = self.section.addresses.iter().filter(|a| !section.addresses.contains(a)).copied().collect();
        let more = section.addresses.iter().any(|a| !self.section.addresses.contains(a));
        self.machine.change(section.settings.clone(), now);
        self.section = section;
        if self.held.is_none() {
            return false;
        }
        self.remove(now, world, &gone);
        if more {
            self.held = Some((now, 0));
            self.round = Some((0, now));
        }
        !gone.is_empty()
    }

    fn report(&self) -> Report {
        Report {
            section: self.section.clone(),
            phase: self.machine.phase(),
            why: self.why.clone(),
            since: self.since,
            master: self.master,
            taken: self.taken,
            sent: self.sent,
            received: self.received,
            refused: self.refused,
        }
    }
}

fn words(why: Why) -> String {
    match why {
        Why::Started => "it listens whether there is a master".into(),
        Why::Owner => "the addresses belong to this machine".into(),
        Why::Silence(time) => format!("nothing was heard of another one for {:.1} s", time.as_secs_f64()),
        Why::MasterLeft => "the one before has left".into(),
        Why::Preempted(from, priority) => format!("it goes before {from} with the priority {priority}"),
        Why::Yielded(from, priority) => format!("{from} is the master, with the priority {priority}"),
        Why::Stopped => "it is stopped".into(),
        Why::Relieved(from) => format!("it is stopped, and {from} has taken over"),
        Why::Unrelieved => "it is stopped, and nobody has taken over".into(),
    }
}

impl Node {
    /// The sections of the configuration from now on. Those that were there before go on as they are.
    pub fn configure(&mut self, now: Instant, world: &mut dyn World, sections: Vec<Section>) {
        self.news = true;
        let mut before = std::mem::take(&mut self.routers);
        let mut kept = Vec::new();
        let mut fresh = Vec::new();
        for (place, section) in sections.into_iter().enumerate() {
            match before.iter().position(|r| r.section.is_same_router(&section)) {
                Some(i) => kept.push((place, before.swap_remove(i), section)),
                None => fresh.push((place, section)),
            }
        }
        // Where an address may have been taken away.
        let mut lost: Vec<String> = fresh.iter().map(|(_, section): &(_, Section)| section.interface.clone()).collect();
        // First those go that are no longer there: another one may get their addresses.
        for mut old in before {
            lost.push(old.section.interface.clone());
            let steps = old.machine.stop();
            old.act(now, world, steps);
        }
        let mut routers: Vec<(usize, Router)> = kept
            .into_iter()
            .map(|(place, mut router, section)| {
                if router.change(section, now, world) {
                    lost.push(router.section.interface.clone());
                }
                (place, router)
            })
            .collect();
        routers.extend(fresh.into_iter().map(|(place, section)| (place, Router::new(section, now, world))));
        routers.sort_by_key(|(place, _)| *place);
        self.routers = routers.into_iter().map(|(_, router)| router).collect();
        self.renew_beside(now, world, &lost);
    }

    /// Whether there is somebody on this machine who serves.
    pub fn serves(&mut self, now: Instant, serves: bool) {
        match serves {
            true => (self.idle, self.served) = (None, true),
            false => _ = self.idle.get_or_insert(now),
        }
    }

    /// Does all that is due, and says when there will be something again.
    pub fn run(&mut self, now: Instant, world: &mut dyn World) -> Option<Instant> {
        let shared: Vec<IpAddr> = self.routers.iter().flat_map(|r| r.section.ips()).collect();
        let mut lost = Vec::new();
        for r in &mut self.routers {
            r.look(now, world, &shared);
            if !self.served {
                continue;
            }
            let held = r.held.is_some();
            self.news |= r.run(now, world, self.idle, self.leaving);
            if held && r.held.is_none() {
                lost.push(r.section.interface.clone());
            }
        }
        self.renew_beside(now, world, &lost);
        self.routers.iter().map(Router::next).min()
    }

    /// The system takes other addresses of the same network away together with the first one of it. (Not
    /// with `net.ipv4.conf.*.promote_secondaries`.)
    fn renew_beside(&mut self, now: Instant, world: &mut dyn World, interfaces: &[String]) {
        for r in self.routers.iter_mut().filter(|r| interfaces.contains(&r.section.interface)) {
            if let Some((at, _)) = &mut r.held {
                *at = now;
                r.renew(now, world);
            }
        }
    }

    /// A packet of the protocol that has come on this interface.
    pub fn receive(&mut self, now: Instant, world: &mut dyn World, interface: &str, envelope: &Envelope, message: &[u8]) {
        let Some(id) = packet::id_of(message) else { return };
        let v6 = envelope.to.is_ipv6();
        // (Other routers may share the network, with ids of their own.)
        let Some(r) = self.routers.iter_mut().find(|r| r.section.id == id && r.section.interface == interface && r.section.is_v6() == v6) else { return };
        let held = r.held.is_some();
        self.news |= r.receive(now, world, envelope, message);
        if held && r.held.is_none() {
            self.renew_beside(now, world, &[interface.to_owned()]);
        }
    }

    /// This machine is to stop: the masters say so, and stay until others have taken over, though not
    /// for longer than `most`.
    pub fn leave(&mut self, now: Instant, world: &mut dyn World, most: Duration) {
        self.leaving = true;
        self.news = true;
        for r in &mut self.routers {
            // The others wait for less than one interval, their own processes for a moment.
            let limit = (r.section.settings.every.time() + Duration::from_millis(500)).min(most);
            let steps = r.machine.leave(now, limit);
            r.act(now, world, steps);
        }
    }

    /// The same without waiting for anybody.
    pub fn stop(&mut self, now: Instant, world: &mut dyn World) {
        self.leaving = true;
        self.news = true;
        for r in &mut self.routers {
            let steps = r.machine.stop();
            r.act(now, world, steps);
        }
    }

    /// Whether no address is here any more, after [`leave`](Node::leave).
    pub fn has_left(&self) -> bool {
        self.leaving && self.routers.iter().all(|r| r.machine.phase() == Phase::Initialize)
    }

    /// Whether a phase has changed since the last call, or a reason for it.
    pub fn has_news(&mut self) -> bool {
        std::mem::take(&mut self.news)
    }

    pub fn reports(&self) -> Vec<Report> {
        self.routers.iter().map(Router::report).collect()
    }
}
