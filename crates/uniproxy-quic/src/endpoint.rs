//! What one thread does with a UDP socket: it receives datagrams and hands them to their
//! connections, some of which live on other threads.

use std::cell::{Cell, RefCell};
use std::future::{Future, poll_fn};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::pin;
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::{Duration, Instant};

use bytes::BytesMut;
use quinn_proto::{ConnectionEvent, ConnectionHandle, DatagramEvent, EndpointConfig, EndpointEvent, Event, Transmit};
use uniproxy_addr::Addr;
use uniproxy_io::Sock;
use uniproxy_io::inbox::{Inbox, LONGEST};
use uniproxy_io::sock;
use uniproxy_rt::{self as rt, OwnCalls, Receiver, Sender};

use crate::cid::{self, Cids, Keeper, THREADS};
use crate::connection::{Connection, Lost};
use crate::generation::{Generation, Whose, Word};
use crate::link::Link;
use crate::listener::Accepting;
use crate::notify::Notify;
use crate::memory::Pool;
use crate::settings::{Keys, Settings};
use crate::socket::{Arrival, Socket};

/// Datagrams that may wait for a thread which others received for it. More are lost, as they
/// would be if its socket were full.
const MOST_PASSED: usize = 4096;

/// What the threads that share an address know of each other.
pub(crate) struct Shared {
    pub addr: SocketAddr,
    pub settings: Settings,
    pub generation: Generation,
    cids: Cids,
    /// The system gives all datagrams of one sender to one thread.
    spread: bool,
    threads: Vec<Thread>,
    /// How many threads may still have connections.
    busy: AtomicUsize,
    /// Handshakes of all threads that are under way, if somebody wants to know ([`Settings::retry_from_total`]).
    pub handshakes: Option<Arc<AtomicUsize>>,
    /// See [`Settings::send_memory`].
    pub send_memory: Option<Arc<Pool>>,
}

struct Thread {
    config: Arc<EndpointConfig>,
    /// Its socket and what the others pass to it, until it takes them.
    own: Mutex<Option<(Sock, Receiver<Passed>)>>,
    pass: Sender<Passed>,
    passed: AtomicUsize,
}

/// What the threads tell each other.
enum Passed {
    /// It came to a thread other than its own.
    Datagram(Arrival, BytesMut),
    /// A newer process reads the sockets from now on.
    Replaced,
    /// No thread has connections any more, nor will it have some.
    Over,
}

impl Shared {
    /// `socks`: one for every thread, or a single one.
    pub fn new(mut socks: Vec<Sock>, threads: usize, keys: &Keys, settings: Settings, generation: Generation) -> io::Result<Shared> {
        if threads > THREADS || socks.is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("QUIC: {} sockets for {threads} threads, of at most {THREADS}", socks.len())));
        }
        let addr = sock::local_addr(&socks[0])?;
        let cids = Cids::new(&keys.identifiers());
        socks.truncate(threads);
        // With fewer sockets than threads, the first one receives for all.
        let spread = socks.len() == threads && sock::is_spread(Addr::Ip(addr));
        while socks.len() < threads {
            socks.push(socks[0].try_clone()?); // to send with
        }
        let of = threads;
        let threads = socks.into_iter().enumerate().map(|(i, sock)| {
            let (pass, passed) = rt::channel();
            let own = Mutex::new(Some((sock, passed)));
            let keeper = Keeper { generation: generation.number(), thread: i };
            Thread { config: settings.endpoint(keys, &cids, keeper, of), own, pass, passed: AtomicUsize::new(0) }
        });
        let threads: Vec<_> = threads.collect();
        let busy = AtomicUsize::new(threads.len());
        let handshakes = settings.retry_from_total.map(|_| Arc::default());
        let send_memory = settings.send_memory.map(|most| Arc::new(Pool::new(most)));
        Ok(Shared { addr, settings, generation, cids, spread, threads, busy, handshakes, send_memory })
    }

    /// The thread for a datagram whose identifier does not tell it. If one thread receives for all,
    /// a new connection may go to any of them, but all of its datagrams must go to the same one.
    fn thread_for(&self, id: &[u8]) -> Option<usize> {
        let mut hash = DefaultHasher::new();
        id.hash(&mut hash);
        (!self.spread).then(|| hash.finish() as usize % self.threads.len())
    }

    fn pass(&self, thread: usize, arrival: Arrival, datagram: BytesMut) {
        let to = &self.threads[thread];
        if to.passed.fetch_add(1, Ordering::Relaxed) < MOST_PASSED {
            to.pass.send(Passed::Datagram(arrival, datagram));
        } else {
            to.passed.fetch_sub(1, Ordering::Relaxed);
        }
    }

    fn tell_all(&self, what: impl Fn() -> Passed) {
        self.threads.iter().for_each(|t| t.pass.send(what()));
    }
}

pub(crate) struct Inner {
    pub shared: Arc<Shared>,
    index: usize,
    pub socket: Rc<Socket>,
    pub quic: RefCell<quinn_proto::Endpoint>,
    /// The connections of this thread, by their handles.
    links: RefCell<Vec<Option<Rc<Link>>>>,
    /// How many there are.
    pub count: Cell<usize>,
    /// `None`: only we open connections.
    pub accepting: Option<Accepting>,
    /// Since when there are no new connections.
    closed: Cell<Option<Instant>>,
    /// A newer process reads the sockets.
    replaced: Cell<bool>,
    /// ... and the last of the old ones is gone.
    done: Cell<bool>,
    /// Ends the task that receives, and the one that takes what a newer process passes on.
    stop_receiving: Notify,
    stop_taking: Notify,
    /// Where datagrams are written before they are sent.
    pub out: RefCell<Vec<u8>>,
}

impl Inner {
    /// Starts the work of the thread `index`. Once per thread.
    pub fn start(shared: Arc<Shared>, index: usize, accepting: Option<Accepting>) -> io::Result<Rc<Inner>> {
        let thread = &shared.threads[index];
        let own = thread.own.lock().unwrap_or_else(|p| p.into_inner()).take();
        let (sock, passed) = own.expect("started twice on a thread");
        let socket = Rc::new(Socket::new(sock)?);
        let server = accepting.as_ref().map(|a| a.server.clone());
        let quic = quinn_proto::Endpoint::new(thread.config.clone(), server, socket.never_fragments(), None);
        let receives = shared.spread || index == 0;
        let inner = Rc::new(Inner {
            shared,
            index,
            socket,
            quic: RefCell::new(quic),
            links: RefCell::default(),
            count: Cell::default(),
            accepting,
            closed: Cell::default(),
            replaced: Cell::default(),
            done: Cell::default(),
            stop_receiving: Notify::default(),
            stop_taking: Notify::default(),
            out: RefCell::default(),
        });
        if receives {
            rt::spawn(inner.clone().receive());
        }
        rt::spawn(inner.clone().take_passed(passed));
        if index == 0
            && let Some(inbox) = inner.shared.generation.take_inbox()
        {
            let calls = OwnCalls::from_sock(inbox.sock()?);
            rt::spawn(inner.clone().take_from_newer(inbox, calls));
        }
        Ok(inner)
    }

    async fn receive(self: Rc<Self>) {
        let mut room = self.socket.room();
        while let Some(got) = unless(&self.stop_receiving, self.socket.recv(&mut room)).await {
            match got {
                Ok(messages) => room.each(messages, |arrival, datagram| self.sort(arrival, datagram)),
                Err(_) => rt::sleep(Duration::from_millis(10)).await, // out of memory, or the like
            }
        }
    }

    async fn take_passed(self: Rc<Self>, passed: Receiver<Passed>) {
        while let Some(next) = passed.recv().await {
            match next {
                Passed::Datagram(arrival, datagram) => {
                    self.shared.threads[self.index].passed.fetch_sub(1, Ordering::Relaxed);
                    self.arrived(arrival, datagram);
                }
                Passed::Replaced => {
                    self.replaced.set(true);
                    self.stop_receiving.notify();
                }
                Passed::Over => {
                    self.stop_receiving.notify();
                    return self.stop_taking.notify();
                }
            }
        }
    }

    /// Reads what the process that replaces this one has to say.
    async fn take_from_newer(self: Rc<Self>, inbox: Inbox, calls: OwnCalls) {
        const AT_ONCE: usize = 32;
        let mut room = vec![[0; LONGEST]; AT_ONCE];
        let mut lens = Vec::with_capacity(AT_ONCE);
        loop {
            lens.clear();
            let read = calls.read(|_| {
                for message in &mut room {
                    match inbox.recv(message) {
                        Ok(len) => lens.push(len),
                        Err(_) if !lens.is_empty() => break,
                        Err(e) => return Err(e),
                    }
                }
                Ok(())
            });
            if !matches!(unless(&self.stop_taking, read).await, Some(Ok(()))) {
                return;
            }
            for (message, len) in room.iter().zip(&lens) {
                match Word::read(&message[..*len]) {
                    Some(Word::Reads(addr)) if addr == self.shared.addr => self.shared.tell_all(|| Passed::Replaced),
                    Some(Word::Datagram(arrival, datagram)) => self.sort(arrival, datagram),
                    _ => {}
                }
            }
        }
    }

    /// Gives a datagram to whom it is for.
    fn sort(self: &Rc<Self>, arrival: Arrival, datagram: &[u8]) {
        let Some(id) = cid::of(datagram) else { return };
        let thread = match self.shared.cids.read(id) {
            None => self.shared.thread_for(id),
            Some(keeper) => match self.shared.generation.sort(keeper.generation, arrival, datagram, &mut self.out.borrow_mut()) {
                Whose::Ours => Some(keeper.thread).filter(|t| *t < self.shared.threads.len()),
                Whose::Passed | Whose::Newer => return,
                Whose::Nobodys => None, // the client will hear so
            },
        };
        match thread {
            Some(other) if other != self.index => self.shared.pass(other, arrival, datagram.into()),
            _ => self.arrived(arrival, datagram.into()),
        }
    }

    fn arrived(self: &Rc<Self>, Arrival { from, to, ecn }: Arrival, datagram: BytesMut) {
        let mut out = self.out.borrow_mut();
        out.clear();
        let size = datagram.len();
        let event = self.quic.borrow_mut().handle(rt::now(), from, to, ecn, datagram, &mut out);
        match event {
            None => {}
            Some(DatagramEvent::ConnectionEvent(ConnectionHandle(i), event)) => {
                let link = self.links.borrow().get(i).cloned().flatten();
                if let Some(link) = link {
                    link.arrived(event, size);
                }
            }
            Some(DatagramEvent::NewConnection(incoming)) => self.decide(incoming, &mut out),
            Some(DatagramEvent::Response(answer)) => self.answer(&answer, &out),
        }
    }

    /// Sends something that belongs to no connection. If there is no room for it, it is lost: the
    /// client will ask again.
    pub fn answer(&self, t: &Transmit, bytes: &[u8]) {
        self.socket.send(t, &bytes[..t.size], None);
    }

    /// Our address, of which the system has told `ip` with a datagram.
    pub fn local_addr(&self, ip: Option<IpAddr>) -> SocketAddr {
        SocketAddr::new(ip.unwrap_or(self.shared.addr.ip()), self.shared.addr.port())
    }

    pub fn add(self: &Rc<Self>, handle: ConnectionHandle, quic: quinn_proto::Connection) -> Rc<Link> {
        let link = Rc::new(Link::new(quic, handle, self.clone()));
        let mut links = self.links.borrow_mut();
        if links.len() <= handle.0 {
            links.resize(handle.0 + 1, None);
        }
        links[handle.0] = Some(link.clone());
        self.count.set(self.count.get() + 1);
        link
    }

    /// What a connection tells the endpoint, and the answer.
    pub fn concerning(&self, handle: ConnectionHandle, event: EndpointEvent) -> Option<ConnectionEvent> {
        let gone = event.is_drained();
        let answer = self.quic.borrow_mut().handle_event(handle, event);
        if gone && self.links.borrow_mut()[handle.0].take().is_some() {
            self.count.set(self.count.get() - 1);
            self.end_if_unused();
        }
        answer
    }

    pub fn closed_at(&self) -> Option<Instant> {
        self.closed.get()
    }

    pub fn is_replaced(&self) -> bool {
        self.replaced.get()
    }

    /// No new connections from now on. Those that exist go on.
    pub fn close(&self) {
        if self.closed.get().is_none() {
            self.closed.set(Some(rt::now()));
        }
        self.end_if_unused();
    }

    /// The tasks go on while another thread has connections: it may be this one that receives for
    /// it.
    fn end_if_unused(&self) {
        if self.closed.get().is_some() && self.count.get() == 0 && !self.done.replace(true) && self.shared.busy.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.shared.tell_all(|| Passed::Over);
        }
    }
}

/// So often a client is asked for a sign while its handshake waits for a certificate (see `session`).
const SIGN: Duration = Duration::from_millis(250);

/// Waits until the handshake of a new connection is complete, or, if `early`, until the client may be heard before that.
pub(crate) async fn handshake(link: Rc<Link>, until: Instant, early: bool) -> Result<Connection, Lost> {
    // Closed and forgotten when it is dropped.
    let connection = Connection::new(link.clone());
    loop {
        let event = link.quic.borrow_mut().poll();
        match event {
            Some(Event::Connected) => {
                link.flush(); // the peer waits for our last word
                return Ok(connection.ready(true));
            }
            Some(Event::ConnectionLost { reason }) => return Err(reason.into()),
            Some(_) => {}
            None if early && link.quic.borrow().has_0rtt() => {
                link.flush();
                return Ok(connection.ready(false));
            }
            None if rt::now() >= until => return Err(Lost::TimedOut),
            None if link.waits_for_certificate() => {
                let next = until.min(rt::now() + SIGN);
                link.wait(Some(next)).await;
                if rt::now() >= next {
                    link.quic.borrow_mut().ping();
                }
            }
            None => link.wait(Some(until)).await,
        }
    }
}

/// What `f` gives, or `None` once `over` is notified.
async fn unless<F: Future>(over: &Notify, f: F) -> Option<F::Output> {
    let mut f = pin!(f);
    poll_fn(|cx| match over.poll(cx) {
        Poll::Ready(()) => Poll::Ready(None),
        Poll::Pending => f.as_mut().poll(cx).map(Some),
    })
    .await
}
