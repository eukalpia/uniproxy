//! What the tasks of one `peers` section share. The section runs on thread 0 only, so the state
//! is in `Cell`s and `RefCell`s and the tasks reach it through an `Rc`.
//!
//! Rules, as peers.c has them:
//! - Of two sessions with the same remote member, the one that was accepted last stays; the older
//!   one is closed (`superseded`). A connect side that lost its session waits a random delay
//!   before it connects again.
//! - Our own name is accepted only from the machine itself: a loopback address, or the address we
//!   listen on. Such a session is the old process of a reload teaching the new one.
//! - After a reload the new process waits a few seconds for its old teacher before it asks the
//!   remote members for the whole table.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use uniproxy_config::model::{Net, may_connect};
use uniproxy_core::names::{Names, Target};
use uniproxy_peers::timing::RESYNC_TIMEOUT_MS;
use uniproxy_peers::{CloseReason, Event, Role, Session};
use uniproxy_rt::{self as rt, note};

use super::mirror::Mirror;
use super::tls::Tls;

/// Most accepted connections that are not yet closed. A stranger on the port costs one of these
/// until its handshake times out.
pub(super) const MAX_ACCEPTED: usize = 64;

/// One section, as the tasks of thread 0 see it.
pub(crate) struct Hub {
    pub(super) name: String,
    pub(super) local: String,
    pub(super) epoch: Instant,
    pub(super) mirrors: Vec<Mirror>,
    /// Remote members, by name, with their addresses.
    pub(super) remotes: Vec<(String, Remote)>,
    /// Follows the members whose address is a host name.
    names: Option<Arc<Names>>,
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
    /// Remote learning waits until this instant (hub clock, ms), for a teacher of this machine.
    hold_until: Option<u64>,
    /// A session that could ask for the table, once the hold is over.
    pending_ask: Cell<bool>,
    /// A session has been asked for the full table and has not answered yet.
    asking: Cell<bool>,
    /// The session that was asked for the table.
    asker: Cell<u64>,
    /// The table is complete: a teacher or a remote member said it had everything.
    complete: Cell<bool>,
    /// Connections accepted and not yet closed.
    pub(super) accepted: Cell<usize>,
    /// Set when the accept loop has stopped: a handover may now connect to our own address.
    pub(super) accept_closed: Cell<bool>,
    /// Sessions opened so far, and the id of the current session for each remote member.
    serial: Cell<u64>,
    current: RefCell<HashMap<String, u64>>,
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
            listen_ip: parts.listen_ip,
            tls: parts.tls,
            max_frames: parts.max_frames,
            allow: parts.allow,
            refused_at: Cell::new(None),
            hold_until,
            pending_ask: Cell::new(false),
            asking: Cell::new(false),
            asker: Cell::new(0),
            complete: Cell::new(false),
            accepted: Cell::new(0),
            accept_closed: Cell::new(false),
            serial: Cell::new(0),
            current: RefCell::new(HashMap::new()),
        }
    }

    /// Milliseconds since the epoch of the stick tables. Both the session and the tables use it.
    pub(super) fn now(&self) -> u64 {
        rt::now().saturating_duration_since(self.epoch).as_millis() as u64
    }

    /// Whether a plain connection from `from` is taken: see [`uniproxy_config::model::may_connect`].
    /// With TLS the certificate decides, and this is not asked.
    pub(super) fn may_connect(&self, from: Option<IpAddr>) -> bool {
        if self.tls.is_some() {
            return true;
        }
        let Some(ip) = from else { return false };
        let mut members = self.member_ips();
        members.extend(self.listen_ip);
        may_connect(&self.allow, &members, ip)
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

    /// Whether `from` may use our own name: the machine itself, which is a loopback address or the
    /// address we listen on.
    pub(super) fn is_self(&self, from: Option<IpAddr>) -> bool {
        match from {
            None => true,
            Some(ip) => ip.is_loopback() || self.listen_ip == Some(ip),
        }
    }

    /// A session with every table of the section, for the role and the remote name given. Our own
    /// name is among the names it accepts only when `allow_self`. A teacher is built with
    /// `teach`: it sends everything at once.
    pub(super) fn session(&self, role: Role, remote: &str, allow_self: bool, teach: bool) -> Option<(Session, u64)> {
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

    /// Whether a session with the remote member `name` is open. A connect side does not connect
    /// then: the peer's own connection is the one that counts (peers.c, `peer->appctx`).
    pub(super) fn has_live(&self, name: &str) -> bool {
        self.current.borrow().contains_key(name)
    }

    /// The session `serial` has ended: it no longer counts for its remote member.
    pub(super) fn ended(&self, name: &str, serial: u64) {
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

    /// Asks `s` for the whole table if the table is not complete and nobody is asked yet.
    fn ask(&self, s: &mut Session, serial: u64) {
        if !self.complete.get() && !self.asking.get() && s.request_resync() {
            self.asking.set(true);
            self.asker.set(serial);
            self.pending_ask.set(false);
        }
    }

    /// Asks a session that could not ask before the hold was over. Called by each session once
    /// per tick.
    pub(super) fn tick_ask(&self, s: &mut Session, serial: u64) {
        if self.pending_ask.get() && self.may_ask() && s.is_established() {
            self.ask(s, serial);
        }
    }

    /// Acts on what a session reported. `serial` is the session's id.
    pub(super) fn handle(&self, s: &mut Session, serial: u64, events: Vec<Event>) {
        for ev in events {
            match ev {
                Event::Established => {
                    let name = s.remote_name().to_owned();
                    self.take_over(&name, serial);
                    if self.may_ask() {
                        self.ask(s, serial);
                    } else {
                        self.pending_ask.set(true);
                    }
                }
                // A teacher (ours, or a remote member) has sent all of it: nothing is missing.
                Event::ResyncFinished { partial } => {
                    self.asking.set(false);
                    if !partial {
                        self.complete.set(true);
                        self.pending_ask.set(false);
                    }
                }
                Event::EntryUpdated { table, key, .. } => {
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
                    CloseReason::Timeout | CloseReason::Shutdown => {}
                },
                Event::TableDefined { matched: false, name, .. } => {
                    note!("peers {}: {} defines table \"{name}\" that is not here; its updates are skipped", self.name, s.remote_name());
                }
                Event::TableDefined { .. } | Event::Acked { .. } | Event::ResyncRequested | Event::Heartbeat => {}
            }
        }
        // A session that ends before its table is complete gives the question back.
        if s.is_closed() && self.asking.get() && self.asker.get() == serial {
            self.asking.set(false);
        }
    }
}

/// What the builder of a section hands to [`Hub::new`].
pub(super) struct Parts {
    pub(super) name: String,
    pub(super) local: String,
    pub(super) epoch: Instant,
    pub(super) mirrors: Vec<Mirror>,
    pub(super) remotes: Vec<(String, Remote)>,
    pub(super) names: Option<Arc<Names>>,
    pub(super) listen_ip: Option<IpAddr>,
    pub(super) tls: Option<Tls>,
    /// Frames one session sends before it reads again.
    pub(super) max_frames: usize,
    pub(super) allow: Vec<Net>,
    /// Started by a reload: the old process of this machine may teach us.
    pub(super) reloading: bool,
}

/// Where a remote member is: a fixed address, or a host name and port that is looked up.
pub(crate) enum Remote {
    Fixed(SocketAddr),
    Named { host: String, port: u16 },
}
