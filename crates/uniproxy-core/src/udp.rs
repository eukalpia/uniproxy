//! Datagrams (UDP): those of one client belong together, and go to one server for as long as they come.
//!
//! Such a *session* is a client (its address and port) and the address of this machine that it talks to.
//! It has a socket of its own that is connected to the server, so whatever comes there is for this
//! client, and the system tells when nobody is at the port. The datagrams go on as they are, with their
//! borders; an answer leaves from the address that the client has asked.
//!
//! The system gives all datagrams of a client to one thread, which has the session, and no other thread
//! touches it. Nothing is allocated for a datagram of a session that exists, and nothing waits: what
//! cannot be sent at once is lost and counted, as it would be on the way.
//!
//! The address of a datagram may be a lie. So there is a limit for the sessions of all and of each
//! client, and when there is no place left, only those that no server has ever answered make room, on
//! whichever thread they are. A client never gets more than its server has said.

use std::cell::RefCell;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::pin;
use std::rc::{Rc, Weak};
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::time::{Duration, Instant};

use uniproxy_acl::conv::Scratch;
use uniproxy_io::Sock;
use uniproxy_io::datagrams::{self, Datagrams, Room};
use uniproxy_io::sock;
use uniproxy_rt::{self as rt, OwnCalls};

use crate::client_ctx::{ClientCtx, Wire};
use crate::front_rules::Guest;
use crate::gate::{Gate, Open};
use crate::greeting::Ends;
use crate::lb::{Lease, Picker};
use crate::meter::Meter;
use crate::sessions::{Door, Session};
use crate::tcp_rules::{self, Place, TcpRules};
use crate::visit::{Journal, Reported};

use bell::Bell;
use clients::Clients;
use counts::Mine;
pub use counts::{Counts, Lost, prometheus};
use handover::{After, Kin};
use live::{Guards, Live};
use strangers::Strangers;
use table::{Key, Table};

mod bell;
mod clients;
mod counts;
pub mod handover;
mod live;
mod strangers;
mod table;

/// What a listener is to do, as the configuration says.
pub struct Settings {
    /// The frontend: how many sessions there may be, and whether it takes new ones.
    pub gate: Arc<Gate>,
    /// Rules of `connection`, and the key that `balance hash` makes.
    pub rules: Option<Arc<TcpRules>>,
    /// The stick tables of the process, for the rules. `None`: it has none.
    pub stick: Option<crate::stick::Shared>,
    /// How long a session may be silent.
    pub timeout: Duration,
    /// Answers to wait for, for each datagram of the client. `None`: as many as come.
    pub responses: Option<u32>,
    /// Sessions that one client may have.
    pub per_client: u32,
    pub threads: usize,
    /// The processes before and after this one. `None`: there are none.
    pub kin: Option<Arc<Kin>>,
}

/// A UDP listener, as all threads see it.
pub struct Listener {
    settings: Settings,
    clients: Arc<Clients>,
    strangers: Strangers,
    /// The threads that have taken in all who talk from the worker before this one (see `handover`).
    moved_in: AtomicUsize,
    counts: Counts,
}

impl Listener {
    pub fn new(settings: Settings) -> Arc<Listener> {
        let (clients, strangers) = (Clients::new(settings.per_client), Strangers::new(settings.threads));
        let counts = Counts::new(settings.threads);
        Arc::new(Listener { settings, clients, strangers, moved_in: AtomicUsize::new(0), counts })
    }

    pub fn name(&self) -> &str {
        self.settings.gate.name()
    }

    pub fn counts(&self) -> &Counts {
        &self.counts
    }
}

/// How long a session may be silent once the process ends: what is on its way still arrives.
const LAST_WORDS: Duration = Duration::from_secs(1);
/// Servers that are tried for a new session.
const ATTEMPTS: usize = 4;
/// A server at whose port nobody was gets no new sessions for so long, if there is another one.
const SHUNNED: Duration = Duration::from_secs(5);
/// Sessions that end in one go. The others have their turn between.
const AT_ONCE: usize = 256;
/// So many more than `max_sessions` there may be for a moment, an eighth of it between these two: other threads are about to
/// end as many.
const AHEAD: (u32, u32) = (4, 32);

thread_local! {
    /// Room for what comes. The listeners of a thread and their sessions share it, one after another.
    static ROOM: RefCell<Room> = RefCell::default();
}

/// Serves `listener` with `sock` on the thread `thread`, until the process ends and the sessions are over.
/// `journal` is told about every session.
pub async fn serve(sock: Sock, listener: Arc<Listener>, thread: usize, picker: Picker, meter: Meter, journal: Option<Journal>) -> io::Result<()> {
    let _alive = rt::AcceptLoop::enter();
    let here = Here::new(sock, listener.clone(), thread, picker, meter, journal)?;
    let kin = listener.settings.kin.as_deref();
    if let Some(kin) = kin {
        here.take_in(kin).await;
    }
    // (Not before: whoever had the socket until now may read each datagram by itself.)
    datagrams::take_in_pieces(here.io.sock(), true);
    let sweeping = here.clone();
    let sweeper = rt::spawn(async move { rt::keep_running("the end of silent UDP sessions", LAST_WORDS, || sweeping.clone().sweep()).await });
    let giving = here.clone();
    let giver = rt::spawn(async move { rt::keep_running("the end of UDP sessions for others", LAST_WORDS, || giving.clone().give_way()).await });
    while rt::until_shutdown(pin!(here.take())).await.is_some() {}
    giver.abort();
    match kin.map(|kin| (kin.after(here.addr), kin)) {
        Some((After::Followed, kin)) => {
            sweeper.abort();
            here.hand_over(kin).await;
        }
        // The port is to be free soon: somebody else may want it.
        Some((After::Closed, _)) => {
            let _ = rt::timeout(LAST_WORDS, here.finish()).await;
            here.end_all();
        }
        Some((After::Nobody, _)) | None => here.finish().await,
    }
    sweeper.abort();
    Ok(())
}

/// A listener on one thread.
struct Here {
    of: Arc<Listener>,
    thread: usize,
    io: OwnCalls,
    addr: SocketAddr,
    picker: Picker,
    meter: Meter,
    journal: Option<Journal>,
    door: Rc<Door>,
    table: RefCell<Table<Rc<Live>>>,
    /// Servers at whose port nobody was, by number, and until when they are passed over.
    shunned: RefCell<Vec<(u64, Instant)>>,
    /// There is a session, and there was none.
    came: Bell,
    /// There is none any more.
    gone: Bell,
}

impl Here {
    fn new(sock: Sock, of: Arc<Listener>, thread: usize, picker: Picker, meter: Meter, journal: Option<Journal>) -> io::Result<Rc<Here>> {
        datagrams::may_be_cut(&sock);
        let (addr, door) = (sock::local_addr(&sock)?, Door::of(&of.settings.gate));
        Ok(Rc::new(Here {
            of,
            thread,
            io: OwnCalls::from_sock(sock),
            addr,
            picker,
            meter,
            journal,
            door,
            table: RefCell::default(),
            shunned: RefCell::default(),
            came: Bell::default(),
            gone: Bell::default(),
        }))
    }

    fn counts(&self) -> Mine<'_> {
        self.of.counts.of(self.thread)
    }

    /// New clients are for the next process. Those that talk may end what they have begun.
    async fn finish(self: &Rc<Self>) {
        while self.table.borrow().len() > 0 {
            self.gone.or(pin!(self.take())).await;
        }
    }

    /// Waits for datagrams of clients, and passes on what has come.
    async fn take(self: &Rc<Self>) {
        let got = self.io.read_all(|fd| ROOM.with_borrow_mut(|room| room.recv(fd))).await;
        match got {
            Ok(pieces) => ROOM.with_borrow(|room| (0..pieces).for_each(|i| self.alone(|| self.from_client(&room.get(i))))),
            // Out of memory, or the like. The socket is as good as before.
            Err(_) => rt::sleep(Duration::from_millis(10)).await,
        }
    }

    /// A bug that some datagrams run into costs these and no others: nobody else reads the socket.
    fn alone(&self, work: impl FnOnce()) {
        if catch_unwind(AssertUnwindSafe(work)).is_err() {
            self.counts().lost(Lost::Refused, 1);
        }
    }

    fn from_client(self: &Rc<Self>, d: &Datagrams<'_>) {
        let Some(from) = d.from else { return };
        if !d.whole {
            return self.counts().lost(Lost::Size, d.count());
        }
        let key = Key::of(from, d.to);
        let live = self.table.borrow().get(&key).cloned();
        let refused_by = match live {
            Some(live) => match self.up(&live, d) {
                Ok(()) => return,
                Err(server) => Some(server),
            },
            None => None,
        };
        self.begin(key, from, d, refused_by);
    }

    /// Passes datagrams on to the server of `live`. `Err`: nobody is there any more, the session is over,
    /// and this is the number of the server.
    fn up(&self, live: &Rc<Live>, d: &Datagrams<'_>) -> Result<(), u64> {
        let sent = match live.send(d.bytes, d.each) {
            Err(e) if is_nobody(&e) => {
                let server = live.lease.server().number();
                self.refused(live, &e);
                return Err(server);
            }
            sent => sent,
        };
        self.table.borrow_mut().touch(live.at.get(), rt::now());
        self.asked(live, d, sent);
        Ok(())
    }

    /// The client has sent `d`, and `sent` became of it.
    fn asked(&self, live: &Rc<Live>, d: &Datagrams<'_>, sent: io::Result<usize>) {
        let n = self.passed(d, sent);
        self.counts().up(n);
        live.up(n, bytes_of(d, n));
        if self.has_heard_all(live) {
            self.end(live, "--");
        }
    }

    /// `responses`: whether the server of `live` has said all that was to be expected.
    fn has_heard_all(&self, live: &Live) -> bool {
        live.answers_left(self.of.settings.responses) == Some(0)
    }

    /// How many of the datagrams have been sent. The others are counted as lost.
    fn passed(&self, d: &Datagrams<'_>, sent: io::Result<usize>) -> usize {
        let (n, why) = match sent {
            // (The rest did not fit any more.)
            Ok(n) => (n, Lost::Buffer),
            Err(e) => (0, why_lost(&e)),
        };
        let missing = d.count() - n;
        if missing > 0 {
            self.counts().lost(why, missing);
        }
        n
    }

    /// What the server of `live` has said goes to the client, as far as it was to be expected.
    fn down(&self, live: &Rc<Live>, d: &Datagrams<'_>) {
        let mut d = *d;
        if let Some(left) = live.answers_left(self.of.settings.responses) {
            if left == 0 {
                return;
            }
            d.bytes = &d.bytes[..bytes_of(&d, left as usize) as usize];
        }
        let d = &d;
        let way = datagrams::Way { to: live.client, from: live.to };
        let sent = self.io.write_now(|fd| datagrams::send(fd, Some(way), d.bytes, d.each));
        let n = self.passed(d, sent.unwrap_or_else(|| Err(io::ErrorKind::WouldBlock.into())));
        self.counts().down(n);
        if live.down(n, bytes_of(d, n), d.count()) {
            live.lease.server().passive().report_connect(true);
            self.answered(live, rt::now());
        } else {
            self.table.borrow_mut().touch(live.at.get(), rt::now());
        }
    }

    /// A server has said something to the client of `live`, for the first time.
    fn answered(&self, live: &Rc<Live>, used: Instant) {
        self.table.borrow_mut().answered(live.at.get(), used);
        self.tell_strangers();
    }

    /// The other threads are to know how many sessions without an answer there are here.
    fn tell_strangers(&self) {
        self.of.strangers.are(self.thread, self.table.borrow().unanswered_count());
    }

    /// Nobody is at the port of the server of `live`.
    fn refused(&self, live: &Rc<Live>, e: &io::Error) {
        live.meter.broken(false);
        self.shun(live.lease.server(), e);
        self.end(live, if live.is_answered() { "SD" } else { "SC" });
    }

    fn shun(&self, server: &crate::lb::Server, e: &io::Error) {
        server.unreachable(e);
        server.passive().report_connect(false);
        let mut shunned = self.shunned.borrow_mut();
        shunned.retain(|(number, _)| *number != server.number());
        shunned.push((server.number(), rt::now() + SHUNNED));
    }

    /// The end of a session, once. `how`: in the two letters of HAProxy.
    fn end(&self, live: &Rc<Live>, how: &'static str) {
        if self.detach(live) {
            let mut visit = live.visit.borrow_mut();
            visit.end = live.fate.end(visit.session.end(how));
        }
    }

    /// Takes a session out of the table, and nobody listens to its server any more. False: it is out already.
    fn detach(&self, live: &Rc<Live>) -> bool {
        let at = live.at.replace(live::NOWHERE);
        if self.table.borrow_mut().remove(at).is_none() {
            return false;
        }
        self.tell_strangers();
        if let Some(task) = live.task.take() {
            task.abort();
        }
        if self.table.borrow().len() == 0 {
            self.gone.ring();
        }
        true
    }

    /// Ends those that are silent for too long.
    async fn sweep(self: Rc<Self>) {
        loop {
            let stopping = rt::shutdown_requested();
            let patience = if stopping { self.of.settings.timeout.min(LAST_WORDS) } else { self.of.settings.timeout };
            let now = rt::now();
            for _ in 0..AT_ONCE {
                let silent = self.table.borrow().most_silent().filter(|(_, since)| *since + patience <= now).map(|(live, _)| live.clone());
                let Some(live) = silent else { break };
                self.end(&live, if self.of.settings.responses.is_some() && !live.is_answered() { "sD" } else { "cD" });
            }
            let due = self.table.borrow().most_silent().map(|(_, since)| since + patience);
            match due {
                Some(due) if due <= now => rt::yield_now().await,
                Some(due) if stopping => rt::sleep_until(due).await,
                Some(due) => _ = rt::until_shutdown(pin!(rt::sleep_until(due))).await,
                None => self.came.wait().await,
            }
        }
    }
}

/// How a session begins.
impl Here {
    /// `refused_by`: the server that this client has just lost.
    #[cold]
    fn begin(self: &Rc<Self>, key: Key, from: SocketAddr, d: &Datagrams<'_>, refused_by: Option<u64>) {
        let gate = &self.of.settings.gate;
        let lost = |why| self.counts().lost(why, d.count());
        if rt::shutdown_requested() || !gate.enabled() {
            return lost(Lost::Closed);
        }
        // A thread that has a flood gives the places that others were promised before it looks for one of its own.
        self.give_up(AT_ONCE as u32);
        // Before anything else, for a flood is to cost little.
        let place = gate.try_enter();
        if place.is_none() && self.table.borrow().unanswered().is_none() && !self.of.strangers.elsewhere(self.thread) {
            return lost(Lost::Sessions);
        }
        let connected = self.meter.connected();
        let guest = match self.admit(from, d.to) {
            Ok(guest) => guest,
            Err(why) => return lost(why),
        };
        let Some(seat) = self.of.clients.enter(from.ip()) else { return lost(Lost::Client) };
        let Some(place) = place.or_else(|| self.make_room()) else { return lost(Lost::Sessions) };
        let mut visit = self.visit(guest, key);
        let (lease, io, header) = match self.find_server(&mut visit, d, refused_by) {
            Ok(found) => found,
            Err(why) => return lost(why),
        };
        let cuts = lease.server().cuts();
        let live = Live::new(self, (from, d.to), io, lease, visit, Guards { _connected: connected, _seat: seat, place: Some(place).into() });
        self.enlist(key, &live, rt::now());
        // On the list first, and then the look: an order that comes from now on finds it there.
        if live.lease.server().cuts() != cuts {
            return self.end(&live, "SC");
        }
        let sent = live.begin(&header, d.bytes, d.each);
        self.asked(&live, d, sent);
    }

    fn place(&self) -> Place<'_> {
        Place { gate: &self.of.settings.gate, pool: self.picker.pool(), meter: &self.meter }
    }

    /// The rules, on a client that talks to the address `to`.
    fn admit(&self, from: SocketAddr, to: Option<IpAddr>) -> Result<Guest, Lost> {
        let to = SocketAddr::new(to.unwrap_or(self.addr.ip()).to_canonical(), self.addr.port());
        let mut guest = Guest::new(Ends { client: from.into(), local: Some(to.into()) }, self.of.settings.stick.as_ref());
        let Some(rules) = &self.of.settings.rules else { return Ok(guest) };
        if rules.front.on_connection(&self.place(), Wire::Datagram, &mut guest).is_ok() {
            return Ok(guest);
        }
        if !guest.asked.is_empty() {
            // Only the lines that the rules have asked for are written.
            let session = Session::unlisted(guest.ends.client);
            Reported::new(guest, session, self.journal.clone()).refused = true;
        }
        self.meter.denied();
        Err(Lost::Rules)
    }

    /// The session of a client, for the lists and for the log. It has no server yet.
    fn visit(self: &Rc<Self>, guest: Guest, key: Key) -> Reported {
        let way = live::Line { here: Rc::downgrade(self), key };
        let session = Session::begin_with(&self.door, guest.ends.client, way);
        session.works();
        let mut visit = Reported::new(guest, session, self.journal.clone());
        (visit.end, visit.queued, visit.datagrams) = ("SC", Some(Duration::ZERO), Some([0; 2]));
        visit
    }

    /// Puts a session that was last used at `used` on the lists, and has its task wait for the server.
    fn enlist(self: &Rc<Self>, key: Key, live: &Rc<Live>, used: Instant) {
        crate::cut::remember(live);
        let was_empty = {
            let mut table = self.table.borrow_mut();
            live.at.set(table.insert(key, live.clone(), used));
            table.len() == 1
        };
        self.tell_strangers();
        if was_empty {
            self.came.ring();
        }
        live.task.replace(Some(rt::spawn(live.clone().listen(self.clone()))));
    }

    /// The place of a session that was never answered: the one that has been silent for the longest time, on the
    /// thread that has the most of them. Whoever has been answered stays, however many new ones come.
    fn make_room(&self) -> Option<Open> {
        let Settings { gate, .. } = &self.of.settings;
        let most = gate.max_connections();
        if gate.enabled() && self.of.strangers.end_one_elsewhere(self.thread, (most / 8).clamp(AHEAD.0, AHEAD.1) as usize) {
            return gate.enter_instead();
        }
        // The place goes from hand to hand: given back, it would be anybody's.
        let place = self.end_unanswered()?.guards.place.take();
        if gate.open() <= most as usize + self.of.strangers.wanted() {
            return place;
        }
        // There are more than there may be: the limit was changed, or two threads were at it at the same moment. So another one
        // goes as well, and not the one who has just come.
        if self.end_unanswered().is_some() {
            return place;
        }
        drop(place);
        gate.try_enter()
    }

    /// Ends the session that has been silent for the longest time of those without an answer, if there is one here.
    fn end_unanswered(&self) -> Option<Rc<Live>> {
        let live = self.table.borrow().unanswered().cloned()?;
        self.end(&live, "RD");
        self.counts().evicted();
        Some(live)
    }

    /// Ends sessions whose places the other threads have given to their clients.
    async fn give_way(self: Rc<Self>) {
        loop {
            self.of.strangers.are_wanted(self.thread).await;
            self.give_up(AT_ONCE as u32);
            rt::yield_now().await;
        }
    }

    /// The same at once, `most` of them.
    fn give_up(&self, most: u32) {
        let n = self.of.strangers.wanted_of(self.thread).min(most);
        for _ in 0..n {
            // (None: they have been answered meanwhile. Then there is one more than the limit until somebody goes.)
            if self.end_unanswered().is_none() {
                break;
            }
        }
        if n > 0 {
            self.of.strangers.have_ended(self.thread, n);
        }
    }

    /// A server for the client of `visit`, with a socket that is connected to it, and what goes before the
    /// first datagram.
    fn find_server(&self, visit: &mut Reported, first: &Datagrams<'_>, refused_by: Option<u64>) -> Result<(Lease, OwnCalls, Vec<u8>), Lost> {
        let at = &self.place();
        let key = self.of.settings.rules.as_ref().and_then(|rules| {
            let pins = rules.pools.first()?.pins.as_ref()?;
            let one = &first.bytes[..first.each.min(first.bytes.len())];
            let ctx = ClientCtx { payload: Some(one), ..tcp_rules::seen(at, visit) };
            pins.of(&ctx, &mut Scratch::default(), None).key()
        });
        let client = visit.ends.client.ip();
        let mut tried: Vec<u64> = Vec::new();
        for attempt in 0..ATTEMPTS {
            let lease = self.pick(client, key, refused_by, &tried).ok_or(Lost::Server)?;
            visit.server = Some(lease.seat().clone());
            visit.session.asks(lease.server());
            visit.retries = attempt as u32;
            let ctx = tcp_rules::seen(at, visit);
            match live::open(lease.server(), &ctx) {
                Ok((io, header)) => return Ok((lease, io, header)),
                // No free port or descriptor: no server is to blame, and none would do.
                Err(e) if rt::failed_here(&e) => {
                    lease.server().unreachable(&e);
                    return Err(Lost::Refused);
                }
                Err(e) => {
                    self.shun(lease.server(), &e);
                    self.meter.unreachable(lease.server(), attempt + 1 < ATTEMPTS);
                    tried.push(lease.server().number());
                }
            }
        }
        Err(Lost::Server)
    }

    /// The balancer's choice. Servers that were not there a moment ago come last, and none of those that
    /// were `tried` just now.
    fn pick(&self, client: Option<IpAddr>, key: Option<u64>, refused_by: Option<u64>, tried: &[u64]) -> Option<Lease> {
        let now = rt::now();
        let mut avoid: Vec<u64> = {
            let mut shunned = self.shunned.borrow_mut();
            shunned.retain(|(_, until)| *until > now);
            shunned.iter().map(|(number, _)| *number).collect()
        };
        avoid.extend(refused_by);
        avoid.extend(tried);
        let from = |avoid: &[u64]| self.picker.pick_for(client, key, avoid);
        from(&avoid).or_else(|| if avoid.len() == tried.len() { None } else { from(tried) })
    }
}

/// Whether the server is not there: its machine has said that nobody is at the port, or a router that
/// there is no way to it.
fn is_nobody(e: &io::Error) -> bool {
    use io::ErrorKind::{ConnectionRefused, ConnectionReset, HostUnreachable, NetworkUnreachable};
    matches!(e.kind(), ConnectionRefused | ConnectionReset | HostUnreachable | NetworkUnreachable)
}

fn why_lost(e: &io::Error) -> Lost {
    match datagrams::why(e) {
        datagrams::Why::Full => Lost::Buffer,
        datagrams::Why::TooLong => Lost::Size,
        datagrams::Why::Other => Lost::Refused,
    }
}

/// The bytes of the first `n` datagrams.
fn bytes_of(d: &Datagrams<'_>, n: usize) -> u64 {
    d.bytes.len().min(n.saturating_mul(d.each)) as u64
}

type Home = Weak<Here>;
