//! One session: the socket to its server, and all that ends with it.

use std::cell::{Cell, RefCell};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::rc::Rc;
use std::time::Duration;

use uniproxy_io::connect::datagrams_to;
use uniproxy_io::datagrams;
use uniproxy_rt::{self as rt, JoinHandle, OwnCalls, PathState};

use super::{Here, Home, Key, ROOM, is_nobody};
use crate::announce::{Announce, Client};
use crate::client_ctx::ClientCtx;
use crate::cut::{self, Cuttable, Fate, Why};
use crate::gate::Open;
use crate::lb::{Lease, Server};
use crate::meter;
use crate::pace::Way;
use crate::sessions;
use crate::visit::Reported;
use crate::way::way_for;

/// The place of a session that is in no table.
pub(super) const NOWHERE: u32 = u32::MAX;

/// Datagrams that come in one go from a server that says much.
const MUCH: usize = 8;

/// (The place on the server is given back first, and the line of the log is written while the client
/// still counts.)
pub(super) struct Live {
    /// Its place in the table.
    pub at: Cell<u32>,
    pub client: SocketAddr,
    /// The address of this machine that the client talks to, as the system says it.
    pub to: Option<IpAddr>,
    pub io: OwnCalls,
    pub lease: Lease,
    pub meter: meter::Session,
    pub fate: Fate,
    pub tally: Tally,
    pub visit: RefCell<Reported>,
    /// Waits for what the server says.
    pub task: RefCell<Option<JoinHandle>>,
    pub here: Home,
    _guards: Guards,
}

/// What a session holds of what is counted, until it is over.
pub(super) struct Guards {
    pub _connected: meter::Client,
    pub _seat: super::clients::Seat,
    pub _place: Open,
}

/// The datagrams of a session.
#[derive(Default)]
pub(super) struct Tally {
    /// Those of the client, whether they have reached the server or not: it waits for the answers.
    asked: Cell<u64>,
    /// What the server has said.
    answers: Cell<u64>,
    /// The system gives what the server says in pieces.
    in_pieces: Cell<bool>,
}

impl Tally {
    /// The datagrams of the client, and those of the server.
    pub fn both(&self) -> (u64, u64) {
        (self.asked.get(), self.answers.get())
    }

    pub fn set(&self, asked: u64, answers: u64) {
        self.asked.set(asked);
        self.answers.set(answers);
    }
}

impl Live {
    /// A session of `here` for a client and the address it talks to, that is in no table yet.
    pub fn new(here: &Rc<Here>, (client, to): (SocketAddr, Option<IpAddr>), io: OwnCalls, lease: Lease, mut visit: Reported, guards: Guards) -> Rc<Live> {
        (visit.end, visit.connect) = ("--", Some(Duration::ZERO));
        if let Some(stick) = &visit.stick {
            stick.session_started();
        }
        Rc::new(Live {
            at: Cell::new(NOWHERE),
            client,
            to,
            io,
            meter: here.meter.session(lease.seat(), Duration::ZERO),
            lease,
            fate: Fate::default(),
            tally: Tally::default(),
            visit: RefCell::new(visit),
            task: RefCell::default(),
            here: Rc::downgrade(here),
            _guards: guards,
        })
    }

    /// Sends datagrams to the server.
    pub fn send(&self, bytes: &[u8], each: usize) -> io::Result<usize> {
        self.io.write_now(|fd| datagrams::send(fd, None, bytes, each)).unwrap_or_else(|| Err(io::ErrorKind::WouldBlock.into()))
    }

    /// The same for the first ones: `header` goes with the very first.
    pub fn begin(&self, header: &[u8], bytes: &[u8], each: usize) -> io::Result<usize> {
        if header.is_empty() {
            return self.send(bytes, each);
        }
        let (first, rest) = bytes.split_at(each.min(bytes.len()));
        let first = [header, first].concat();
        let sent = self.send(&first, first.len())?;
        if rest.is_empty() { Ok(sent) } else { Ok(sent + self.send(rest, each).unwrap_or(0)) }
    }

    /// The client has said `asked` datagrams, `n` of which went on.
    pub fn up(&self, n: usize, bytes: u64, asked: usize) {
        self.tally.asked.set(self.tally.asked.get() + asked as u64);
        self.moved(Way::Up, n, bytes);
    }

    /// The server has said `answers` datagrams, `n` of which went on. Whether these are the first.
    pub fn down(&self, n: usize, bytes: u64, answers: usize) -> bool {
        let before = self.tally.answers.get();
        self.tally.answers.set(before + answers as u64);
        self.moved(Way::Down, n, bytes);
        before == 0
    }

    fn moved(&self, way: Way, n: usize, bytes: u64) {
        self.meter.moved(way, bytes);
        let mut visit = self.visit.borrow_mut();
        let (sum, at) = if way == Way::Up { (&visit.up, 0) } else { (&visit.down, 1) };
        sum.set(sum.get() + bytes);
        if let Some(stick) = &visit.stick {
            if way == Way::Up { stick.count_bytes(bytes, 0) } else { stick.count_bytes(0, bytes) }
        }
        if let Some(datagrams) = &mut visit.datagrams {
            datagrams[at] += n as u64;
        }
    }

    pub fn is_answered(&self) -> bool {
        self.tally.answers.get() > 0
    }

    /// `responses`: whether all has been said that was to be expected.
    pub fn has_all_answers(&self) -> bool {
        let Some(here) = self.here.upgrade() else { return false };
        let each = here.of.settings.responses;
        each.is_some_and(|each| self.tally.answers.get() >= self.tally.asked.get().saturating_mul(each.into()))
    }

    /// Passes on what the server says, until the session ends: then this is dropped where it waits.
    pub async fn listen(self: Rc<Self>, here: Rc<Here>) {
        loop {
            let got = self.io.read_all(|fd| ROOM.with_borrow_mut(|room| room.recv(fd))).await;
            match got {
                Ok(pieces) => {
                    ROOM.with_borrow(|room| (0..pieces).for_each(|i| here.alone(|| here.down(&self, &room.get(i)))));
                    if self.has_all_answers() {
                        return here.end(&self, "--");
                    }
                    if let Some(e) = ROOM.with_borrow_mut(|room| room.failed()).filter(is_nobody) {
                        return here.refused(&self, &e);
                    }
                    if pieces >= MUCH && !self.tally.in_pieces.replace(true) {
                        datagrams::take_in_pieces(self.io.sock(), true);
                    }
                }
                Err(e) if is_nobody(&e) => return here.refused(&self, &e),
                // Out of memory, or the like.
                Err(_) => rt::sleep(Duration::from_millis(10)).await,
            }
        }
    }
}

/// A socket that is connected to `server`, for the client of `ctx`, and the PROXY header for it if there
/// is one.
pub(super) fn open(server: &Server, ctx: &ClientCtx<'_>) -> io::Result<(OwnCalls, Vec<u8>)> {
    let addr = server.addr().inet().filter(|_| server.is_placed());
    let addr = addr.ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "it has no address for UDP"))?;
    let client = ctx.ends.local.map(|dst| Client::new(ctx.ends.client, dst));
    let announced = server.introduction().announce_datagrams(client, Some(ctx));
    let way = way_for(server.way().map(|w| &**w), announced.as_ref(), true)?;
    let sock = datagrams_to(&addr, &way.socket)?;
    Ok((OwnCalls::from_sock(sock), announced.as_ref().map(Announce::header).unwrap_or_default().to_vec()))
}

impl Cuttable for Live {
    fn serves(&self, server: u64) -> bool {
        self.lease.server().number() == server
    }

    fn cut(&self, why: Why) {
        self.fate.seal(why);
        self.end_from_outside("SD");
    }

    /// Its server has no strict limit for connections: nobody waits for its place.
    fn spare(&self) -> Option<bool> {
        None
    }
}

impl Live {
    fn end_from_outside(&self, how: &'static str) {
        let Some(here) = self.here.upgrade() else { return };
        let live = here.table.borrow().at(self.at.get()).cloned();
        live.iter().for_each(|live| here.end(live, how));
    }
}

impl Drop for Live {
    fn drop(&mut self) {
        cut::forget(self);
    }
}

/// How others on this thread get at a session: `show sess`, `shutdown session`.
pub(super) struct Line {
    pub here: Home,
    pub key: Key,
}

impl sessions::Way for Line {
    fn end(&self) -> bool {
        let Some(here) = self.here.upgrade() else { return false };
        let live = here.table.borrow().get(&self.key).cloned();
        live.iter().for_each(|live| here.end(live, "CD"));
        live.is_some()
    }

    fn path(&self) -> PathState {
        PathState::default()
    }
}
