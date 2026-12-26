//! What the tasks of one `peers` section share. The section runs on the dedicated peers thread
//! only, so the state is in `Cell`s and `RefCell`s and the tasks reach it through an `Rc`.
//!
//! Rules, as peers.c has them:
//! - Of two sessions with the same remote member, the one that was accepted last stays; the older
//!   one is closed (`superseded`). A connect side that lost its session waits a random delay
//!   before it connects again.
//! - Unlike there, a session with a member at its address of the configuration is not given up for a
//!   connection from elsewhere that only says that it is this member. (Behind a NAT a member never comes from its
//!   address: then each connection is as good as the other, and the last one stays.)
//! - Our own name is accepted only from the address that a connection to our own port comes from: the one we
//!   listen on, or loopback if we listen on all. Such a session is the old process of a reload teaching the new one, and
//!   what it says counts for the whole only in a process that a reload has started. With TLS the
//!   client certificate decides, as it names the holder: the name the handshake gives must be one
//!   of the names of the certificate, and our own name needs a certificate with our name.
//! - After a reload the new process waits a few seconds for its old teacher before it asks the
//!   remote members for the whole table.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use uniproxy_api::peers::{PeersMember, PeersSection, PeersShared, PeersTable};
use uniproxy_config::model::{Net, may_connect};
use uniproxy_core::names::{Names, Target};
use uniproxy_peers::timing::RESYNC_TIMEOUT_MS;
use uniproxy_peers::{CloseReason, Event, Role, Session};
use uniproxy_rt::{self as rt, note};

use super::mirror::Mirror;
use super::seats::{ALL, Seat, Seats};
use super::tls::Tls;

/// A member that is asked for the whole table, and of which nothing comes for so long, does not keep the others
/// from being asked, ...
const SILENT: Duration = Duration::from_secs(5);
/// ... nor one that goes on and on. Nothing is lost by it: both answers count.
const LONGEST_ANSWER: Duration = Duration::from_secs(60);

/// One section, as the tasks of the peers thread see it.
pub(crate) struct Hub {
    pub(super) name: String,
    pub(super) local: String,
    pub(super) epoch: Instant,
    pub(super) mirrors: Vec<Mirror>,
    /// Remote members, by name, with their addresses.
    pub(super) remotes: Vec<(String, Remote)>,
    /// Follows the members whose address is a host name.
    names: Option<Arc<Names>>,
    /// The shard of each remote member (0: none).
    member_shards: Vec<(String, u32)>,
    /// The address we listen on, when we are a member: the machine's own addresses for a teacher.
    pub(super) listen_ip: Option<IpAddr>,
    /// TLS of the sections: `None` when connections are plain.
    pub(super) tls: Option<Tls>,
    /// Frames one session sends before it reads again.
    pub(super) max_frames: usize,
    /// Networks that may connect besides the members (plain connections only).
    pub(super) allow: Vec<Net>,
    /// When the last refusal was noted: one note a minute per section.
    refused_at: Cell<Option<Instant>>,
    /// When a refusal of a handshake (an unknown peer, a certificate that does not name it) was
    /// last told.
    handshake_refusal_at: Cell<Option<Instant>>,
    /// When an unknown table name sent by a peer was last logged.
    unknown_table_at: Cell<Option<Instant>>,
    /// Remote learning waits until this instant (hub clock, ms), for a teacher of this machine.
    hold_until: Option<u64>,
    /// The shards whose members have answered with a full table (HAProxy's resync per shard).
    covered: RefCell<BTreeSet<u32>>,
    /// Members that have answered with what they had, which is not all there is. They send the rest
    /// as they learn it, so they are not asked again while they stay connected (peers.c,
    /// `PEER_F_LEARN_NOTUP2DATE`).
    told_in_part: RefCell<BTreeSet<String>>,
    /// A session has been asked for the full table and has not answered yet.
    asking: Cell<bool>,
    /// The session that was asked for the table, its member, when, and when an entry has come last.
    asker: Cell<u64>,
    asked: RefCell<String>,
    asked_at: Cell<Instant>,
    heard_at: Cell<Instant>,
    /// For a while there has been nobody to ask: what is here is all there is, as far as one can know.
    settled: Cell<bool>,
    /// When that will be, if nothing happens before (hub clock, ms).
    settles_at: Cell<u64>,
    /// The table is complete: a teacher or a remote member said it had everything.
    complete: Cell<bool>,
    /// Connections accepted and not yet closed.
    seats: Seats,
    /// When a connection without a place was last told.
    full_at: Cell<Option<Instant>>,
    /// Set when the accept loop has stopped: a handover may now connect to our own address.
    pub(super) accept_closed: Cell<bool>,
    /// Sessions opened so far, and the id of the current session for each remote member.
    serial: Cell<u64>,
    current: RefCell<HashMap<String, u64>>,
    /// Where the sessions come from that others have opened, unless a certificate names them.
    origins: RefCell<HashMap<u64, IpAddr>>,
    /// What `show peers` shows about each member, by name.
    stats: RefCell<HashMap<String, Stat>>,
    /// The members in the order of the configuration: name, is this machine, address as written.
    member_list: Vec<(String, bool, String)>,
    /// Where the snapshot for `show peers` is published.
    shared: PeersShared,
    /// Something changed since the last publication.
    dirty: Cell<bool>,
    last_publish: Cell<Option<Instant>>,
}

impl Hub {
    pub(super) fn new(parts: Parts) -> Hub {
        let hold_until = parts.reloading.then_some(RESYNC_TIMEOUT_MS);
        Hub {
            name: parts.name,
            local: parts.local,
            epoch: parts.epoch,
            mirrors: parts.mirrors,
            remotes: parts.remotes,
            names: parts.names,
            member_shards: parts.member_shards,
            listen_ip: parts.listen_ip,
            tls: parts.tls,
            max_frames: parts.max_frames,
            allow: parts.allow,
            refused_at: Cell::new(None),
            handshake_refusal_at: Cell::new(None),
            unknown_table_at: Cell::new(None),
            hold_until,
            covered: RefCell::new(BTreeSet::new()),
            told_in_part: RefCell::new(BTreeSet::new()),
            asking: Cell::new(false),
            asker: Cell::new(0),
            asked: RefCell::default(),
            asked_at: Cell::new(rt::now()),
            heard_at: Cell::new(rt::now()),
            settled: Cell::new(false),
            settles_at: Cell::new(hold_until.unwrap_or(0) + RESYNC_TIMEOUT_MS),
            complete: Cell::new(false),
            seats: Seats::default(),
            full_at: Cell::new(None),
            accept_closed: Cell::new(false),
            serial: Cell::new(0),
            current: RefCell::new(HashMap::new()),
            origins: RefCell::default(),
            stats: RefCell::new(HashMap::new()),
            member_list: parts.member_list,
            shared: parts.shared,
            dirty: Cell::new(true),
            last_publish: Cell::new(None),
        }
    }

    /// Milliseconds since the epoch of the stick tables. Both the session and the tables use it.
    pub(super) fn now(&self) -> u64 {
        rt::now().saturating_duration_since(self.epoch).as_millis() as u64
    }

    /// Whether a plain connection from `from` is taken: see [`uniproxy_config::model::may_connect`].
    /// With TLS the certificate decides, and this is not asked.
    pub(super) fn may_connect(&self, from: Option<IpAddr>) -> bool {
        self.tls.is_some() || from.is_some_and(|ip| self.is_known(ip))
    }

    /// Whether the configuration has this address: of a member, of this machine, or in `allow`.
    fn is_known(&self, ip: IpAddr) -> bool {
        let mut members = self.member_ips();
        members.extend(self.listen_ip);
        may_connect(&self.allow, &members, ip)
    }

    /// A place for a connection from `from`. One without a place is closed at once, and that is told once a
    /// minute.
    pub(super) fn seat(&self, from: Option<IpAddr>) -> Option<Seat> {
        let seat = from.and_then(|ip| self.seats.take(ip, self.is_known(ip)));
        if seat.is_none() && may_note(&self.full_at) {
            let who = from.map_or_else(|| "an unknown address".to_string(), |ip| ip.to_string());
            note!("peers {}: connection from {who} closed: too many connections wait for their handshake (of all at most {ALL}, less for addresses that are no member's)", self.name);
        }
        seat
    }

    pub(super) fn leave(&self, seat: Seat) {
        self.seats.leave(seat);
    }

    /// A connection was refused: noted once a minute, with its address.
    pub(super) fn refused(&self, from: Option<IpAddr>) {
        let now = Instant::now();
        let due = self.refused_at.get().is_none_or(|t| now.duration_since(t) >= Duration::from_secs(60));
        if due {
            self.refused_at.set(Some(now));
            let who = from.map_or_else(|| "an unknown address".to_string(), |ip| ip.to_string());
            note!("peers {}: connection from {who} refused: it is neither a member's address nor in allow", self.name);
        }
    }

    /// Whether `from` may use our own name: it is where a process of this machine comes from that connects to our port (see
    /// [`super::link::handover`]).
    pub(super) fn is_self(&self, from: Option<IpAddr>) -> bool {
        let (Some(from), Some(own)) = (from, self.listen_ip) else { return false };
        let (from, own) = (from.to_canonical(), own.to_canonical());
        if own.is_unspecified() || own.is_loopback() { from.is_loopback() } else { from == own }
    }

    /// A session with every table of the section, for the role and the remote name given. Our own
    /// name is among the names it accepts only when `allow_self`. A teacher is built with
    /// `teach`: it sends everything at once.
    pub(super) fn session(&self, role: Role, remote: &str, allow_self: bool, teach: bool) -> Option<(Session, u64)> {
        let shard = self.member_shards.iter().find(|(n, _)| n == remote).map_or(0, |(_, s)| *s);
        let mut names: Vec<&str> = self.remotes.iter().map(|(n, _)| n.as_str()).collect();
        if allow_self {
            names.push(&self.local);
        }
        let mut s = Session::new(role, &self.local, remote)
            .ok()?
            .with_process(std::process::id(), uniproxy_peers::handshake::DEFAULT_RELATIVE_PID)
            .with_known_peers(&names);
        if teach {
            s = s.with_teach_on_connect();
        }
        s = s.with_shard(shard).with_shards_of(&self.member_shards);
        for m in &self.mirrors {
            s.add_table(m.store.clone()).ok()?;
        }
        let id = self.serial.get() + 1;
        self.serial.set(id);
        Some((s, id))
    }

    /// Whether session `serial` for the remote member `name` was replaced by a later one.
    pub(super) fn superseded(&self, name: &str, serial: u64) -> bool {
        self.current.borrow().get(name).is_some_and(|&cur| cur != serial)
    }

    /// The session has been established: it is the current one for its remote member, and the
    /// older one is closed by its own task.
    fn take_over(&self, name: &str, serial: u64) {
        if self.remotes.iter().any(|(n, _)| n == name) {
            self.current.borrow_mut().insert(name.to_owned(), serial);
        }
    }

    /// Nothing but its address `from` tells who has opened the session `serial`.
    pub(super) fn comes_from(&self, serial: u64, from: IpAddr) {
        self.origins.borrow_mut().insert(serial, from);
    }

    /// The members whose sessions the session `serial` may not replace.
    pub(super) fn kept_from(&self, serial: u64) -> Vec<String> {
        let origins = self.origins.borrow();
        let Some(&from) = origins.get(&serial) else { return Vec::new() };
        let is_kept = |name: &str, session: u64| {
            origins.get(&session).is_none_or(|&ip| self.is_address_of(name, ip)) && !self.is_address_of(name, from)
        };
        self.current.borrow().iter().filter(|&(name, &session)| is_kept(name, session)).map(|(name, _)| name.clone()).collect()
    }

    fn is_address_of(&self, name: &str, ip: IpAddr) -> bool {
        self.addresses(name).is_some_and(|(list, _)| list.iter().any(|a| a.ip().to_canonical() == ip.to_canonical()))
    }

    /// Whether a session with the remote member `name` is open. A connect side does not connect
    /// then: the peer's own connection is the one that counts (peers.c, `peer->appctx`).
    pub(super) fn has_live(&self, name: &str) -> bool {
        self.current.borrow().contains_key(name)
    }

    /// The session `serial` has ended: it no longer counts for its remote member.
    pub(super) fn ended(&self, name: &str, serial: u64) {
        self.origins.borrow_mut().remove(&serial);
        let mut current = self.current.borrow_mut();
        if current.get(name) == Some(&serial) {
            current.remove(name);
        }
    }

    /// Where the member `name` is now: its addresses, and the host name it was given by, if any. A
    /// name gives the addresses that were last found, so a lookup that fails keeps the old ones.
    pub(super) fn addresses(&self, name: &str) -> Option<(Vec<SocketAddr>, Option<String>)> {
        match &self.remotes.iter().find(|(n, _)| n == name)?.1 {
            Remote::Fixed(a) => Some((vec![*a], None)),
            Remote::Named { host, port } => {
                let names = self.names.as_ref()?;
                let found = names.servers(&Target::One { host: host.clone(), port: *port });
                let list: Vec<SocketAddr> = found.into_iter().flat_map(|f| f.list).collect();
                (!list.is_empty()).then_some((list, Some(host.clone())))
            }
        }
    }

    /// Every address the remote members have now, the addresses of a name included.
    fn member_ips(&self) -> Vec<IpAddr> {
        let mut out = Vec::new();
        for (_, remote) in &self.remotes {
            match remote {
                Remote::Fixed(a) => out.push(a.ip()),
                Remote::Named { host, port } => {
                    if let Some(names) = &self.names {
                        for found in names.servers(&Target::One { host: host.clone(), port: *port }) {
                            out.extend(found.list.iter().map(|a| a.ip()));
                        }
                    }
                }
            }
        }
        out
    }

    /// The hold is over, or never was.
    fn may_ask(&self) -> bool {
        self.hold_until.is_none_or(|t| self.now() >= t)
    }

    /// The shard of the remote member `name`; 0 for a member without one (and for this machine).
    fn shard_of_member(&self, name: &str) -> u32 {
        self.member_shards.iter().find(|(n, _)| n == name).map_or(0, |(_, s)| *s)
    }

    /// Whether the member `name` may be asked for the table now: the hold is over, the table is
    /// not complete, nobody else is asked, and the member has more to tell. Once there was nobody to ask for
    /// a while nobody is asked any more, as in HAProxy: from then on what is counted here is newer than what a
    /// member remembers of it. A member of a shard that
    /// has answered is not asked (peers.c flags its shard as up to date). Nor is this machine: its old
    /// process teaches unasked, and its new one has nothing to teach.
    fn askable(&self, name: &str) -> bool {
        let shard = self.shard_of_member(name);
        name != self.local
            && !self.complete.get()
            && !self.is_settled()
            && !self.asking.get()
            && self.may_ask()
            && (shard == 0 || !self.covered.borrow().contains(&shard))
            && !self.told_in_part.borrow().contains(name)
    }

    /// Asks `s` for the whole table if it is askable.
    fn ask(&self, s: &mut Session, serial: u64) {
        if self.askable(s.remote_name()) && s.request_resync() {
            self.asking.set(true);
            self.asker.set(serial);
            s.remote_name().clone_into(&mut self.asked.borrow_mut());
            self.asked_at.set(rt::now());
            self.heard_at.set(rt::now());
        }
    }

    /// Whether `member`, when it asks, may be told that it has got all there is: a full answer has come here, or
    /// for a while there was nobody to ask (peers.c, `PEERS_RESYNC_FINISHED`). But not while another
    /// member is telling what it has. (That `member` itself is asked does not matter: it knows what it has.)
    pub(super) fn is_up_to_date(&self, member: &str) -> bool {
        self.complete.get() || (self.is_settled() && !(self.asking.get() && *self.asked.borrow() != member))
    }

    fn is_settled(&self) -> bool {
        let is_alone = || !self.asking.get() && self.may_ask();
        if !self.settled.get() && is_alone() && (self.remotes.is_empty() || self.now() >= self.settles_at.get()) {
            self.settled.set(true);
        }
        self.settled.get()
    }

    /// Nobody is asked now. Without an answer (`is_cut`) there is something that this machine does not know.
    fn stop_asking(&self, is_cut: bool) {
        self.asking.set(false);
        self.settled.set(self.settled.get() && !is_cut);
        self.settles_at.set(self.now() + RESYNC_TIMEOUT_MS);
    }

    /// Lets the next one be asked when the one that is asked does not answer. It is not asked again while it stays
    /// connected; what still comes from it counts.
    fn give_up_waiting(&self) {
        let since = |at: &Cell<Instant>| rt::now().saturating_duration_since(at.get());
        if self.asking.get() && (since(&self.heard_at) >= SILENT || since(&self.asked_at) >= LONGEST_ANSWER) {
            self.stop_asking(true);
            let name = self.asked.take();
            note!("peers {}: {name} has not sent its whole table, another member is asked", self.name);
            self.told_in_part.borrow_mut().insert(name);
        }
    }

    /// The session `serial` does not owe an answer any more: it has given one, or it has ended (`is_cut`).
    fn answered(&self, serial: u64, is_cut: bool) {
        if self.asking.get() && self.asker.get() == serial {
            self.stop_asking(is_cut);
        }
    }

    /// Each session asks again on its ticks: the hold may be over, or another shard may be missing.
    pub(super) fn tick_ask(&self, s: &mut Session, serial: u64) {
        self.give_up_waiting();
        if s.is_established() {
            self.ask(s, serial);
        }
    }

    /// Acts on what a session reported. `serial` is the session's id.
    pub(super) fn handle(&self, s: &mut Session, serial: u64, events: Vec<Event>) {
        for ev in events {
            self.note(s, serial, &ev);
            match ev {
                Event::Established => {
                    let name = s.remote_name().to_owned();
                    self.take_over(&name, serial);
                    self.told_in_part.borrow_mut().remove(&name);
                    self.ask(s, serial);
                }
                // A full answer from a member with no shard is the whole table. From a member
                // with a shard it is that shard only: the table is complete when every shard of
                // the remote members has answered (peers.c, `peer->srv->shard`).
                Event::ResyncFinished { partial } => {
                    self.answered(serial, false);
                    // Without a reload there is no old process of this machine: the other members are asked as ever.
                    if s.remote_name() == self.local && self.hold_until.is_none() {
                        continue;
                    }
                    if partial {
                        self.told_in_part.borrow_mut().insert(s.remote_name().to_owned());
                    } else {
                        let shard = self.shard_of_member(s.remote_name());
                        if shard == 0 {
                            self.complete.set(true);
                        } else {
                            let mut covered = self.covered.borrow_mut();
                            covered.insert(shard);
                            let all = self.member_shards.iter().filter(|(_, s)| *s > 0).all(|(_, s)| covered.contains(s));
                            if all {
                                self.complete.set(true);
                            }
                        }
                    }
                }
                Event::EntryUpdated { table, key, .. } => {
                    if self.asker.get() == serial {
                        self.heard_at.set(rt::now());
                    }
                    if let Some(m) = self.mirrors.get((table as usize).wrapping_sub(1)) {
                        m.apply(&key, self.now());
                    }
                }
                Event::Closed(reason) => match reason {
                    CloseReason::RefusedHandshake(code) | CloseReason::RejectedHandshake(code) => {
                        note!("peers {}: handshake with {} refused with status {code}", self.name, s.remote_name());
                    }
                    CloseReason::ProtocolError | CloseReason::SizeLimit | CloseReason::PeerProtocolError | CloseReason::PeerSizeLimit => {
                        note!("peers {}: session with {} ended: {reason:?}", self.name, s.remote_name());
                    }
                    CloseReason::UnknownPeer { claimed } => {
                        if may_note(&self.handshake_refusal_at) {
                            note!("{}", unknown_peer_text(&self.name, &claimed));
                        }
                    }
                    CloseReason::UncertifiedPeer { claimed, names } => {
                        if may_note(&self.handshake_refusal_at) {
                            note!("{}", uncertified_peer_text(&self.name, &claimed, &names));
                        }
                    }
                    CloseReason::KeptPeer { claimed } => {
                        let from = self.origins.borrow().get(&serial).copied();
                        if let Some(from) = from.filter(|_| may_note(&self.handshake_refusal_at)) {
                            note!("{}", kept_peer_text(&self.name, &claimed, from));
                        }
                    }
                    CloseReason::Timeout | CloseReason::Shutdown => {}
                },
                Event::TableDefined { matched: false, name, .. } => {
                    if may_note(&self.unknown_table_at) {
                        note!("{}", unknown_table_text(&self.name, s.remote_name(), &name));
                    }
                }
                Event::TableDefined { .. } | Event::Acked { .. } | Event::ResyncRequested | Event::Heartbeat => {}
            }
        }
        // A session that ends before its table is complete gives the question back.
        if s.is_closed() {
            self.answered(serial, true);
        }
    }
}

/// What `show peers` knows about one member, as this process has seen it.
#[derive(Default, Clone)]
struct Stat {
    /// The sessions with this member that are established now. Two can be open at once, and
    /// the one that is replaced closes while the other stays up.
    live: BTreeSet<u64>,
    last_handshake: Option<Instant>,
    last_heard: Option<Instant>,
    new_conn: u64,
    proto_err: u64,
    collisions: u64,
    heartbeats_in: u64,
    updates_out: u64,
    updates_in: u64,
    tables: Vec<PeersTable>,
}

/// What the builder of a section hands to [`Hub::new`].
pub(super) struct Parts {
    pub(super) name: String,
    pub(super) local: String,
    pub(super) epoch: Instant,
    pub(super) mirrors: Vec<Mirror>,
    pub(super) remotes: Vec<(String, Remote)>,
    pub(super) names: Option<Arc<Names>>,
    /// The shard of each remote member (0: none).
    pub(super) member_shards: Vec<(String, u32)>,
    pub(super) listen_ip: Option<IpAddr>,
    pub(super) tls: Option<Tls>,
    /// Frames one session sends before it reads again.
    pub(super) max_frames: usize,
    pub(super) allow: Vec<Net>,
    /// Started by a reload: the old process of this machine may teach us.
    pub(super) reloading: bool,
    pub(super) member_list: Vec<(String, bool, String)>,
    pub(super) shared: PeersShared,
}

/// Where a remote member is: a fixed address, or a host name and port that is looked up.
pub(crate) enum Remote {
    Fixed(SocketAddr),
    Named { host: String, port: u16 },
}

impl Hub {
    /// Notes what a session event says about its member, for `show peers`.
    fn note(&self, s: &Session, serial: u64, ev: &Event) {
        let name = s.remote_name();
        let heard = Instant::now();
        self.stat(name, |st| st.last_heard = Some(heard));
        match ev {
            Event::Established => {
                let now = Instant::now();
                self.stat(name, |st| {
                    st.live.insert(serial);
                    st.last_handshake = Some(now);
                    st.new_conn += 1;
                });
            }
            Event::Heartbeat => self.stat(name, |st| st.heartbeats_in += 1),
            Event::Closed(reason) => {
                let proto = matches!(reason, CloseReason::ProtocolError | CloseReason::PeerProtocolError | CloseReason::SizeLimit | CloseReason::PeerSizeLimit);
                self.stat(name, |st| {
                    st.live.remove(&serial);
                    if proto {
                        st.proto_err += 1;
                    }
                });
            }
            _ => return,
        }
        self.dirty.set(true);
    }

    fn stat(&self, name: &str, f: impl FnOnce(&mut Stat)) {
        f(self.stats.borrow_mut().entry(name.to_owned()).or_default());
    }

    /// A session with the member `name` was replaced by a newer one.
    pub(super) fn collided(&self, name: &str) {
        self.stat(name, |st| st.collisions += 1);
        self.dirty.set(true);
    }

    /// The counts and table states of a live session, for `show peers`.
    pub(super) fn report(&self, s: &Session, serial: u64) {
        // Only the session that is current for its member speaks for it.
        if self.current.borrow().get(s.remote_name()) != Some(&serial) {
            return;
        }
        let counts = s.counts();
        let tables = s
            .table_cursors()
            .into_iter()
            .map(|t| PeersTable { name: t.name, acked: t.acked, pushed: t.pushed, local_update: t.local_update })
            .collect();
        self.stat(s.remote_name(), |st| {
            st.updates_out = counts.updates_out;
            st.updates_in = counts.updates_in;
            st.tables = tables;
        });
        self.dirty.set(true);
    }

    /// Publishes the snapshot for `show peers` when something changed and at most once a second.
    /// The lock is held for the copy only; an admin request never waits for the tables.
    pub(super) fn publish_if_due(&self) {
        let due = self.last_publish.get().is_none_or(|t| t.elapsed() >= Duration::from_secs(1));
        if !(self.dirty.get() && due) {
            return;
        }
        let section = self.snapshot();
        self.dirty.set(false);
        self.last_publish.set(Some(Instant::now()));
        let mut state = self.shared.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        match state.sections.iter_mut().find(|s| s.name == self.name) {
            Some(slot) => *slot = section,
            None => state.sections.push(section),
        }
    }

    fn snapshot(&self) -> PeersSection {
        let stats = self.stats.borrow();
        let members = self
            .member_list
            .iter()
            .map(|(name, local, written)| {
                let st = stats.get(name).cloned().unwrap_or_default();
                let addr = if *local { written.clone() } else { self.addresses(name).and_then(|(a, _)| a.first().map(|x| x.to_string())).unwrap_or_else(|| written.clone()) };
                PeersMember {
                    name: name.clone(),
                    local: *local,
                    addr,
                    established: !st.live.is_empty(),
                    last_handshake_ms: st.last_handshake.map(|t| t.elapsed().as_millis() as u64),
                    last_heard_ms: st.last_heard.map(|t| t.elapsed().as_millis() as u64),
                    new_conn: st.new_conn,
                    proto_err: st.proto_err,
                    collisions: st.collisions,
                    heartbeats_in: st.heartbeats_in,
                    updates_out: st.updates_out,
                    updates_in: st.updates_in,
                    tables: st.tables,
                }
            })
            .collect();
        let now = self.now();
        PeersSection {
            name: self.name.clone(),
            resync_left_ms: self.hold_until.and_then(|t| t.checked_sub(now)).filter(|ms| *ms > 0),
            members,
            tables: self.mirrors.iter().map(|m| (m.name().to_owned(), m.entries())).collect(),
            complete: self.complete.get(),
        }
    }
}

/// Whether a refusal may be told now: at most once a minute, like the connections refused at the
/// port. `at` remembers when it was last told.
fn may_note(at: &Cell<Option<Instant>>) -> bool {
    let now = Instant::now();
    let due = at.get().is_none_or(|t| now.duration_since(t) >= Duration::from_secs(60));
    if due {
        at.set(Some(now));
    }
    due
}

/// What is told when a stranger, a name that is no member, asks for a session. Names come from the
/// network: they are shown quoted, so that no byte of them ends the line.
pub(super) fn unknown_peer_text(section: &str, claimed: &str) -> String {
    format!(
        "peers {section}: {claimed:?} is not a member of this section, so its handshake is refused; to let it in, add it as a member"
    )
}

/// What is told when a member presents a certificate that does not name it. The way out is a
/// certificate with the member's name, or `any_name` for the section.
pub(super) fn uncertified_peer_text(section: &str, claimed: &str, names: &[String]) -> String {
    format!(
        "peers {section}: {claimed:?} is a member, but its certificate names {names:?}, not {claimed:?}, so its handshake is refused; the way out: a certificate that names {claimed:?} (a DNS name in its SAN, or its CN without SAN), or any_name: true in the tls of this section to accept any certificate of the CA"
    )
}

/// What is told when a connection from elsewhere says that it is a member that has a session already.
pub(super) fn kept_peer_text(section: &str, claimed: &str, from: IpAddr) -> String {
    format!(
        "peers {section}: a connection from {from} says that it is {claimed:?} and is closed: the session with {claimed:?} at its own address stays"
    )
}

/// What is told when a peer defines a table that this machine does not have. The name comes
/// from the network and is shown quoted so no control byte can forge log lines.
pub(super) fn unknown_table_text(section: &str, peer: &str, name: &str) -> String {
    format!("peers {section}: {peer} defines table {name:?} that is not here; its updates are skipped")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_member_with_the_wrong_certificate_is_told_apart_from_a_stranger() {
        let stranger = unknown_peer_text("pp", "evil\n");
        let wrong = uncertified_peer_text("pp", "pa", &["pb".to_string()]);
        let table = unknown_table_text("pp", "pa", "bad\nforged");
        assert!(stranger.contains("not a member") && !stranger.contains("certificate"));
        assert!(wrong.contains("certificate names [\"pb\"], not \"pa\"") && wrong.contains("any_name: true"));
        assert!(table.contains("\"bad\\nforged\""));
        assert!(!stranger.contains('\n') && !wrong.contains('\n') && !table.contains('\n'), "a name from the network must not end the line");
    }

    #[test]
    fn a_refusal_is_told_once_a_minute() {
        let at = Cell::new(None);
        assert!(may_note(&at));
        assert!(!may_note(&at));
        at.set(Some(Instant::now() - Duration::from_secs(61)));
        assert!(may_note(&at));
    }
}
