//! What one thread does with a UDP socket: it receives datagrams and hands them to their
//! connections, some of which live on other threads.

use std::cell::{Cell, RefCell};
use std::future::{Future, poll_fn};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io;
use std::net::SocketAddr;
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
use uniproxy_io::sock;
use uniproxy_rt::{self as rt, Receiver, Sender};

use crate::cid::{self, Cids};
use crate::connection::{Connection, Lost};
use crate::link::Link;
use crate::listener::Accepting;
use crate::notify::Notify;
use crate::settings::{Keys, Settings};
use crate::socket::{Arrival, Socket};

/// Datagrams that may wait for a thread which others received for it. More are lost, as they
/// would be if its socket were full.
const MOST_PASSED: usize = 4096;

/// What the threads that share an address know of each other.
pub(crate) struct Shared {
    pub addr: SocketAddr,
    pub settings: Settings,
    cids: Cids,
    /// The system gives all datagrams of one sender to one thread.
    spread: bool,
    threads: Vec<Thread>,
}

struct Thread {
    config: Arc<EndpointConfig>,
    /// Its socket and what the others pass to it, until it takes them.
    own: Mutex<Option<(Sock, Receiver<Passed>)>>,
    pass: Sender<Passed>,
    passed: AtomicUsize,
}

/// A datagram that came to a thread other than its own.
type Passed = (Arrival, BytesMut);

impl Shared {
    /// `socks`: one for every thread, or a single one.
    pub fn new(mut socks: Vec<Sock>, threads: usize, keys: &Keys, settings: Settings) -> io::Result<Shared> {
        let addr = sock::local_addr(&socks[0])?;
        let cids = Cids::new(&keys.identifiers(), threads as u16);
        while socks.len() < threads {
            socks.push(socks[0].try_clone()?); // to send with
        }
        let threads = socks.into_iter().enumerate().map(|(i, sock)| {
            let (pass, passed) = rt::channel();
            let own = Mutex::new(Some((sock, passed)));
            Thread { config: settings.endpoint(keys, &cids, i), own, pass, passed: AtomicUsize::new(0) }
        });
        let threads = threads.collect();
        Ok(Shared { addr, settings, cids, spread: sock::is_spread(Addr::Ip(addr)), threads })
    }

    /// The thread that a datagram is for, if it can be told.
    fn thread_of(&self, datagram: &[u8]) -> Option<usize> {
        let id = cid::of(datagram)?;
        // If one thread receives for all, a new connection may go to any of them, but all of its
        // datagrams must go to the same one.
        self.cids.thread(id).or_else(|| {
            let mut hash = DefaultHasher::new();
            id.hash(&mut hash);
            (!self.spread).then_some(hash.finish() as usize % self.threads.len())
        })
    }

    fn pass(&self, thread: usize, datagram: Passed) {
        let to = &self.threads[thread];
        if to.passed.fetch_add(1, Ordering::Relaxed) < MOST_PASSED {
            to.pass.send(datagram);
        } else {
            to.passed.fetch_sub(1, Ordering::Relaxed);
        }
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
    count: Cell<usize>,
    /// `None`: only we open connections.
    pub accepting: Option<Accepting>,
    /// No new connections.
    closed: Cell<bool>,
    /// Nothing is left to do: for the task that receives, and for the one that takes what the
    /// other threads received.
    over: Notify,
    passed_over: Notify,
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
            over: Notify::default(),
            passed_over: Notify::default(),
            out: RefCell::default(),
        });
        if receives {
            rt::spawn(inner.clone().receive());
        }
        rt::spawn(inner.clone().take_passed(passed));
        Ok(inner)
    }

    async fn receive(self: Rc<Self>) {
        let mut room = self.socket.room();
        while let Some(got) = unless(&self.over, self.socket.recv(&mut room)).await {
            match got {
                Ok(messages) => room.each(messages, |arrival, datagram| self.sort(arrival, datagram)),
                Err(_) => rt::sleep(Duration::from_millis(10)).await, // out of memory, or the like
            }
        }
    }

    async fn take_passed(self: Rc<Self>, passed: Receiver<Passed>) {
        while let Some(Some((arrival, datagram))) = unless(&self.passed_over, passed.recv()).await {
            self.shared.threads[self.index].passed.fetch_sub(1, Ordering::Relaxed);
            self.arrived(arrival, datagram);
        }
    }

    fn sort(self: &Rc<Self>, arrival: Arrival, datagram: &[u8]) {
        match self.shared.thread_of(datagram) {
            Some(other) if other != self.index => self.shared.pass(other, (arrival, datagram.into())),
            _ => self.arrived(arrival, datagram.into()),
        }
    }

    fn arrived(self: &Rc<Self>, Arrival { from, to, ecn }: Arrival, datagram: BytesMut) {
        let mut out = self.out.borrow_mut();
        out.clear();
        let event = self.quic.borrow_mut().handle(rt::now(), from, to, ecn, datagram, &mut out);
        match event {
            None => {}
            Some(DatagramEvent::ConnectionEvent(ConnectionHandle(i), event)) => {
                let link = self.links.borrow().get(i).cloned().flatten();
                if let Some(link) = link {
                    link.arrived(event);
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

    pub fn is_closed(&self) -> bool {
        self.closed.get()
    }

    /// No new connections from now on. Those that exist go on.
    pub fn close(&self) {
        self.closed.set(true);
        self.end_if_unused();
    }

    fn end_if_unused(&self) {
        if self.closed.get() && self.count.get() == 0 {
            self.over.notify();
            self.passed_over.notify();
        }
    }
}

/// Waits until the handshake of a new connection is complete.
pub(crate) async fn handshake(link: Rc<Link>, until: Instant) -> Result<Connection, Lost> {
    // Closed and forgotten when it is dropped.
    let connection = Connection::new(link.clone());
    loop {
        let event = link.quic.borrow_mut().poll();
        match event {
            Some(Event::Connected) => {
                link.flush(); // the peer waits for our last word
                return Ok(connection);
            }
            Some(Event::ConnectionLost { reason }) => return Err(reason.into()),
            Some(_) => {}
            None if rt::now() >= until => return Err(Lost::TimedOut),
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
