//! The connections of clients that are open: `show sess`, `shutdown session`, and which of them
//! end when there is no place left for a new one.
//!
//! Each thread has a list of its own, which only it reads and changes: a connection pays for one
//! small allocation, a request for two plain stores. Who wants to see the lists, or to end a
//! connection, asks the threads ([`crate::errand`]). A connection that is to end is broken by its
//! own thread, at the socket: also one that is silent hears of it, in whatever it waits. What it
//! waits for elsewhere, such as a server, ends too ([`Session::unless_killed`]).
//!
//! A connection *rests* while nothing is being done for its client: between two requests, and
//! before the first one is there. That is a store of its own as well; only who needs places looks
//! for those that rest.

use std::cell::{Cell, RefCell};
use std::future::{Future, poll_fn};
use std::io;
use std::pin::Pin;
use std::rc::{Rc, Weak};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::task::{Poll, Waker};
use std::time::{Duration, Instant};

use uniproxy_acl::fact::Fact;
use uniproxy_acl::sample::Sample;
use uniproxy_addr::Addr;
use uniproxy_config::model::CloseSpread;
use uniproxy_rt::{self as rt, Handle, Parting, PathState, TcpStream};

use crate::errand;
use crate::gate::{Full, Gate};
use crate::lb::Server;
use crate::live::{self, Event, Seen};
use crate::sockets::Socket;

pub use quic::{OpenRequest, QuicState, QuicView, QuicWhich};
mod quic;

/// The connection of a client on the list of its thread, until the last clone is dropped.
#[derive(Clone, Debug)]
pub struct Session(Rc<Listed>);

#[derive(Debug)]
struct Listed {
    /// Of the thread, and of the connection among all it has had.
    id: u64,
    client: Cell<Addr>,
    since: Instant,
    /// `None`: it is on no list.
    came: Option<Came>,
    /// Since when it rests.
    rests: Cell<Option<Instant>>,
    /// `None`: its protocol carries one thing at a time.
    manners: RefCell<Option<Spoken>>,
    requests: Cell<u32>,
    /// The number of the server ([`Server::number`]) that was asked last; zero: none yet.
    server: Cell<u64>,
    /// A server asked for NTLM or Negotiate authentication: the connection stays with it.
    private: Cell<bool>,
    killed: Cell<bool>,
    /// The task that serves it.
    task: RefCell<Option<Waker>>,
    /// Its place in the list.
    at: usize,
}

/// The gate of an accept loop, for the sessions of its connections. They share it on their
/// thread: a counter that all threads change would cost each of them more.
#[derive(Debug)]
pub struct Door {
    gate: Arc<Gate>,
    /// The address that they come to, where it is counted by itself.
    socket: Option<Arc<Socket>>,
}

impl Door {
    pub fn of(gate: &Arc<Gate>) -> Rc<Door> {
        Door::at(gate, None)
    }

    pub fn at(gate: &Arc<Gate>, socket: Option<Arc<Socket>>) -> Rc<Door> {
        Rc::new(Door { gate: gate.clone(), socket })
    }
}

/// How a connection has come.
#[derive(Debug)]
struct Came {
    through: Rc<Door>,
    line: Line,
}

/// The way to a client: it can be broken, and it has a state.
enum Line {
    Socket(Handle),
    /// One of many on a socket.
    Other(Box<dyn Way>),
}

/// The way to a client that has no socket of its own.
pub trait Way {
    /// Breaks it, and says whether it was open.
    fn end(&self) -> bool;
    fn path(&self) -> PathState;
    /// What the library tells of a QUIC connection, for `show quic`. `None`: it is not one.
    fn quic(&self) -> Option<QuicState> {
        None
    }
}

impl Line {
    /// Breaks it: whoever waits for the client hears of it. False if it is closed already. One
    /// without a socket has only one way to end.
    fn part(&self, how: Parting) -> bool {
        match self {
            Line::Socket(socket) => socket.part(how),
            Line::Other(way) => way.end(),
        }
    }

    fn path(&self) -> PathState {
        match self {
            Line::Socket(socket) => socket.path(),
            Line::Other(way) => way.path(),
        }
    }

    fn quic(&self) -> Option<QuicState> {
        match self {
            Line::Socket(_) => None,
            Line::Other(way) => way.quic(),
        }
    }
}

impl std::fmt::Debug for Line {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if matches!(self, Line::Socket(_)) { "Socket" } else { "Other" })
    }
}

/// What only the protocol of a connection that carries many requests can do and knows.
pub trait Manners {
    /// Ends the connection politely, and soon: others need its place.
    fn leave(&self);
    /// How often the client has gone against the protocol.
    fn glitches(&self) -> u32;
    /// The requests on the connection at the moment.
    fn streams(&self) -> usize;
    /// The requests on the connection at the moment, for `show quic`.
    fn requests(&self) -> Vec<OpenRequest> {
        Vec::new()
    }
}

struct Spoken(Box<dyn Manners>);

impl std::fmt::Debug for Spoken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Spoken")
    }
}

/// The connections of a thread.
struct Open {
    /// The number of this thread, in the upper bits of the ids.
    thread: u64,
    /// How many it has had.
    had: Cell<u64>,
    list: RefCell<List>,
}

#[derive(Default)]
struct List {
    places: Vec<Weak<Listed>>,
    free: Vec<usize>,
}

/// Bits of an id for the number of the connection: enough for a million a second for years.
const OF_CONNECTION: u32 = 48;

static NEXT_THREAD: AtomicU64 = AtomicU64::new(1);

thread_local! {
    static OPEN: Open = Open {
        thread: NEXT_THREAD.fetch_add(1, Ordering::Relaxed) << OF_CONNECTION,
        had: Cell::new(0),
        list: RefCell::default(),
    };
}

impl Session {
    /// Puts a connection that has just come through `door` on the list of this thread. It rests
    /// until something is done for it.
    pub fn begin(door: &Rc<Door>, socket: &TcpStream, client: Addr) -> Session {
        Session::through(door, Line::Socket(socket.handle()), client)
    }

    /// The same for a connection without a socket of its own.
    pub fn begin_with(door: &Rc<Door>, client: Addr, way: impl Way + 'static) -> Session {
        Session::through(door, Line::Other(Box::new(way)), client)
    }

    fn through(door: &Rc<Door>, line: Line, client: Addr) -> Session {
        if let Some(socket) = &door.socket {
            socket.opened();
        }
        let session = OPEN.with(|open| {
            let had = open.had.get() + 1;
            open.had.set(had);
            let mut list = open.list.borrow_mut();
            let at = list.free.pop().unwrap_or(list.places.len());
            let now = rt::now();
            let listed = Rc::new(Listed {
                id: open.thread | had,
                client: Cell::new(client),
                since: now,
                came: Some(Came { through: door.clone(), line }),
                rests: Cell::new(Some(now)),
                manners: RefCell::default(),
                requests: Cell::new(0),
                server: Cell::new(0),
                private: Cell::new(false),
                killed: Cell::new(false),
                task: RefCell::default(),
                at,
            });
            match list.places.get_mut(at) {
                Some(place) => *place = Rc::downgrade(&listed),
                None => list.places.push(Rc::downgrade(&listed)),
            }
            Session(listed)
        });
        session.0.happens(Event::New, None);
        errand::take_part();
        session
    }

    /// The address that it has come to, where that is counted by itself.
    pub fn counted_at(&self) -> Option<&Socket> {
        self.0.came.as_ref()?.through.socket.as_deref()
    }

    /// One that is on no list: for what the proxy asks in the name of a client who is not to notice it, and for
    /// tests.
    pub fn unlisted(client: Addr) -> Session {
        Session(Rc::new(Listed {
            id: 0,
            client: Cell::new(client),
            since: Instant::now(),
            came: None,
            rests: Cell::new(None),
            manners: RefCell::default(),
            requests: Cell::new(0),
            server: Cell::new(0),
            private: Cell::new(false),
            killed: Cell::new(false),
            task: RefCell::default(),
            at: 0,
        }))
    }

    /// What is known of the connection and of the way to the client, for the rules. The way is a
    /// system call each time.
    pub fn fact(&self, which: Fact) -> Option<Sample<'static>> {
        let line = || self.0.came.as_ref().map(|came| &came.line);
        match which {
            Fact::ClientGlitches => Some(Sample::Int(self.spoken(|m| m.glitches().into()).unwrap_or(0))),
            Fact::ClientStreams => Some(Sample::Int(self.spoken(|m| m.streams() as i64).unwrap_or(1))),
            Fact::ClientPath(what) => crate::path::sample(&line()?.path(), what),
            Fact::ClientSyn if let Line::Socket(socket) = line()? => Some(Sample::Bin(socket.saved_syn()?.into())),
            _ => None,
        }
    }

    fn spoken(&self, ask: impl FnOnce(&dyn Manners) -> i64) -> Option<i64> {
        self.0.manners.borrow().as_ref().map(|spoken| ask(&*spoken.0))
    }

    /// As `show sess` prints it and `shutdown session` takes it.
    pub fn id(&self) -> u64 {
        self.0.id
    }

    /// The process stops, and this is the moment for this connection to end.
    pub fn stops(&self, spread: CloseSpread) -> bool {
        crate::stop::ends(spread, self.0.id)
    }

    /// Breaks the connection off, because rules say so. Everything that is done with it fails from
    /// now on.
    pub fn part(&self, how: Parting) {
        if let Some(came) = &self.0.came {
            came.line.part(how);
        }
    }

    /// Marks its packets for the firewall and for routing. As in HAProxy, nothing marks those of
    /// HTTP/3: many clients share a socket.
    pub fn mark(&self, mark: u32) -> io::Result<()> {
        self.socket().map_or(Ok(()), |socket| socket.mark(mark))
    }

    /// The type of service of its packets.
    pub fn tos(&self, tos: u8) -> io::Result<()> {
        self.socket().map_or(Ok(()), |socket| socket.tos(tos))
    }

    fn socket(&self) -> Option<Handle> {
        match &self.0.came.as_ref()?.line {
            Line::Socket(socket) => Some(*socket),
            Line::Other(_) => None,
        }
    }

    /// Its PROXY header, or a rule, says that this is the client.
    pub fn is_of(&self, client: Addr) {
        self.0.client.set(client);
    }

    /// One more request has come.
    pub fn count_request(&self) {
        self.0.requests.set(self.0.requests.get().saturating_add(1));
        self.works();
        self.0.happens(Event::Request, None);
    }

    /// Something is being done for the client from now on.
    pub fn works(&self) {
        self.0.rests.set(None);
    }

    /// Nothing is being done for the client since then: its place is for others who need it.
    pub fn rests(&self, since: Instant) {
        self.0.rests.set(Some(since));
    }

    /// Its protocol carries many requests: it is asked to end instead of being broken when others
    /// need its place.
    pub fn speaks(&self, manners: impl Manners + 'static) {
        self.0.manners.replace(Some(Spoken(Box::new(manners))));
    }

    /// `server` is being asked for it.
    pub fn asks(&self, server: &Server) {
        self.0.server.set(server.number());
        self.0.happens(Event::Server, Some(server));
    }

    /// A 401 or 407 asked for NTLM or Negotiate: the connection is private to its server, as in
    /// HAProxy (`SESS_FL_PREFER_LAST`), so it goes back to the server it used last. Only for a
    /// connection that carries one request at a time: a multiplexed one (HTTP/2) is shared by
    /// many clients, and NTLM does not work over it.
    pub fn pin_last_server(&self) {
        if self.0.manners.borrow().is_none() {
            self.0.private.set(true);
        }
    }

    /// The number under which a connection to a server is kept for this client alone. `None` if it
    /// carries many requests at a time, which may be of several users, or is on no list.
    pub fn as_owner(&self) -> Option<u64> {
        (self.0.id != 0 && self.0.manners.borrow().is_none()).then_some(self.0.id)
    }

    pub fn prefers_last_server(&self) -> bool {
        self.0.private.get()
    }

    /// Does `work` for the connection; `None` if the connection is killed before it is done.
    pub async fn unless_killed<T>(&self, mut work: Pin<&mut impl Future<Output = T>>) -> Option<T> {
        poll_fn(|cx| {
            if self.0.killed.get() {
                return Poll::Ready(None);
            }
            let mut task = self.0.task.borrow_mut();
            if !task.as_ref().is_some_and(|known| known.will_wake(cx.waker())) {
                *task = Some(cx.waker().clone());
            }
            drop(task);
            work.as_mut().poll(cx).map(Some)
        })
        .await
    }

    /// How something has ended whose end `seen` (the two letters of HAProxy) looks like the
    /// client's doing: `K` says that the operator has ended it.
    pub fn end(&self, seen: &'static str) -> &'static str {
        match seen {
            _ if !self.0.killed.get() => seen,
            "CR" => "KR",
            "CQ" => "KQ",
            "CC" => "KC",
            "CH" => "KH",
            "CD" => "KD",
            "CT" => "KT",
            "CL" => "KL",
            _ => seen,
        }
    }
}

impl Listed {
    /// For `trace` of the runtime API; mostly nobody wants to know.
    fn happens(&self, event: Event, server: Option<&Server>) {
        if let Some(came) = &self.came {
            live::happens(event, || Seen {
                id: self.id,
                client: self.client.get(),
                frontend: came.through.gate.name(),
                server: server.map(Server::name),
                requests: self.requests.get(),
                age: self.since.elapsed(),
            });
        }
    }

    /// Whether its place is one of those that are all taken at `gate`.
    fn helps(&self, gate: &Arc<Gate>, full: Full) -> bool {
        let Some(Came { through, .. }) = &self.came else { return false };
        match full {
            Full::Frontend => Arc::ptr_eq(&through.gate, gate),
            Full::Tls => through.gate.is_tls() && Arc::ptr_eq(through.gate.global(), gate.global()),
            Full::Process => Arc::ptr_eq(through.gate.global(), gate.global()),
        }
    }

    /// Ends it for the sake of others.
    fn leave(&self) {
        self.rests.set(None); // it goes once
        match &*self.manners.borrow() {
            Some(Spoken(manners)) => manners.leave(),
            None => {
                if let Some(came) = &self.came {
                    came.line.part(Parting::Close);
                }
            }
        }
    }
}

impl Drop for Listed {
    fn drop(&mut self) {
        self.happens(Event::End, None);
        if let Some(came) = &self.came {
            if let Some(socket) = &came.through.socket {
                socket.closed();
            }
            // Without a list there is nothing to leave: the thread is ending.
            let _ = OPEN.try_with(|open| {
                let mut list = open.list.borrow_mut();
                list.places[self.at] = Weak::new();
                list.free.push(self.at);
            });
        }
    }
}

/// Which connections to show.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Which {
    pub id: Option<u64>,
    pub frontend: Option<String>,
    /// Whose last server is one of these, by number.
    pub servers: Option<Vec<u64>>,
    /// Open for longer than this.
    pub older: Option<Duration>,
    /// Only QUIC connections, of these kinds.
    pub quic: Option<QuicWhich>,
}

impl Which {
    fn has(&self, s: &Listed) -> bool {
        self.id.is_none_or(|id| id == s.id)
            && self.frontend.as_deref().is_none_or(|name| s.came.as_ref().is_some_and(|came| came.through.gate.name() == name))
            && self.servers.as_ref().is_none_or(|numbers| numbers.contains(&s.server.get()))
            && self.older.is_none_or(|age| s.since.elapsed() > age)
            && self.quic.is_none_or(|want| s.came.as_ref().and_then(|came| came.line.quic()).is_some_and(|state| want.takes(&state)))
    }
}

/// One connection, for the admin endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct View {
    pub id: u64,
    pub frontend: String,
    pub client: Addr,
    pub age: Duration,
    pub requests: u32,
    /// The number of the server that was asked last.
    pub server: Option<u64>,
    /// Set for a QUIC connection, when QUIC connections were asked for.
    pub quic: Option<QuicView>,
}

impl View {
    fn of(s: &Listed, which: &Which) -> View {
        let line = s.came.as_ref().filter(|_| which.quic.is_some()).map(|came| &came.line);
        let quic = line.and_then(Line::quic).map(|state| {
            let (glitches, requests) = match &*s.manners.borrow() {
                Some(Spoken(manners)) => (manners.glitches(), manners.requests()),
                None => (0, Vec::new()),
            };
            QuicView { state, glitches, requests }
        });
        View {
            id: s.id,
            frontend: s.came.as_ref().map_or_else(String::new, |came| came.through.gate.name().to_string()),
            client: s.client.get(),
            age: s.since.elapsed(),
            requests: s.requests.get(),
            server: Some(s.server.get()).filter(|&n| n != 0),
            quic,
        }
    }
}

/// The oldest of the connections that `which` asks for, at most `most`; and how many there are.
pub async fn list(which: Which, most: usize) -> (Vec<View>, usize) {
    let which = Arc::new(which);
    let of_threads = errand::ask(move || {
        OPEN.with(|open| {
            let list = open.list.borrow();
            let mut found: Vec<Rc<Listed>> = list.places.iter().filter_map(Weak::upgrade).filter(|s| which.has(s)).collect();
            let count = found.len();
            if count > most {
                found.select_nth_unstable_by_key(most, |s| s.since);
                found.truncate(most);
            }
            (found.iter().map(|s| View::of(s, &which)).collect::<Vec<_>>(), count)
        })
    })
    .await;
    let count = of_threads.iter().map(|(_, count)| count).sum();
    let mut all: Vec<View> = of_threads.into_iter().flat_map(|(views, _)| views).collect();
    all.sort_by_key(|v| (std::cmp::Reverse(v.age), v.id));
    all.truncate(most);
    (all, count)
}

/// Who has rested for less keeps its place: clients that are busy rest between their requests.
const RESTED: Duration = Duration::from_secs(1);

/// All places of one kind are taken at `gate`: up to `most` of the connections that rest there
/// end, on each thread the oldest first. Does not wait for it.
pub(crate) fn make_room(gate: &Arc<Gate>, full: Full, most: usize) {
    let left = Arc::new(AtomicUsize::new(most));
    errand::send(|| {
        let (gate, left) = (gate.clone(), left.clone());
        move || {
            for s in resting(&gate, full, most) {
                if left.try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1)).is_err() {
                    break;
                }
                s.leave();
                gate.global().evicts();
            }
        }
    });
}

/// Those of this thread that have rested long enough, at most `most`, the oldest first.
fn resting(gate: &Arc<Gate>, full: Full, most: usize) -> Vec<Rc<Listed>> {
    let now = rt::now();
    let since = |s: &Rc<Listed>| s.rests.get().unwrap_or(now);
    let mut found: Vec<Rc<Listed>> = OPEN.with(|open| {
        let list = open.list.borrow();
        let long = |s: &Rc<Listed>| now.saturating_duration_since(since(s)) >= RESTED;
        list.places.iter().filter_map(Weak::upgrade).filter(|s| long(s) && s.helps(gate, full)).collect()
    });
    if found.len() > most {
        found.select_nth_unstable_by_key(most, since);
        found.truncate(most);
    }
    found.sort_unstable_by_key(since);
    found
}

/// Breaks the connection `id`. False if there is none.
pub async fn kill(id: u64) -> bool {
    let done = errand::ask(move || {
        let found = OPEN.with(|open| {
            if id >> OF_CONNECTION != open.thread >> OF_CONNECTION {
                return None;
            }
            open.list.borrow().places.iter().filter_map(Weak::upgrade).find(|s| s.id == id)
        });
        found.is_some_and(|s| {
            s.killed.set(true);
            s.happens(Event::Kill, None);
            let was_open = s.came.as_ref().is_some_and(|came| came.line.part(Parting::Close));
            let task = s.task.take();
            task.into_iter().for_each(Waker::wake);
            was_open
        })
    });
    done.await.contains(&true)
}
