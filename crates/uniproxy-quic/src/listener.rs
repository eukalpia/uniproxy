//! Clients that want to connect: who is let in, and the connections that are ready.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use quinn_proto::{Incoming, ServerConfig};
use uniproxy_io::Sock;
use uniproxy_io::sock::{self, ListenOpts};
use uniproxy_rt::{self as rt, CloseHandle, ThreadCtx};

use crate::connection::{Connection, Lost};
use crate::endpoint::{Inner, Shared, handshake};
use crate::generation::Generation;
use crate::link::Link;
use crate::notify::Notify;
use crate::settings::{Keys, Settings};

/// Listens for all threads of a [`uniproxy_rt::Runtime`]. Cheap to clone.
#[derive(Clone)]
pub struct Listener {
    shared: Arc<Shared>,
    server: Arc<ServerConfig>,
    close: CloseHandle,
}

impl Listener {
    /// Listens at `addr` for `threads` threads. `tls` must know TLS 1.3 and the protocols (ALPN)
    /// that are spoken here.
    pub fn open(
        addr: SocketAddr,
        threads: usize,
        opts: &ListenOpts,
        tls: Arc<rustls::ServerConfig>,
        settings: Settings,
    ) -> io::Result<Listener> {
        Listener::on(sock::udp_open(addr, threads, opts)?, threads, tls, settings, Generation::only())
    }

    /// Listens with sockets that are open already: one for every thread, or fewer, and then the
    /// first receives for all.
    pub fn on(
        socks: Vec<Sock>,
        threads: usize,
        tls: Arc<rustls::ServerConfig>,
        settings: Settings,
        generation: Generation,
    ) -> io::Result<Listener> {
        let keys = Keys::new(generation.secret());
        let server = settings.server(tls, &keys)?;
        let shared = Shared::new(socks, threads, &keys, settings, generation)?;
        Ok(Listener { shared: Arc::new(shared), server, close: CloseHandle::default() })
    }

    /// Tells the processes before this one, if there are some, to leave the sockets to it. They
    /// get what is for their connections from here. To be called when nothing can fail any more,
    /// and the threads start.
    pub fn take_over(&self) {
        self.shared.generation.announce(self.shared.addr);
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.shared.addr
    }

    /// Tells those who [accept](Endpoint::accept) to [end](Endpoint::close) that.
    pub fn close_handle(&self) -> CloseHandle {
        self.close.clone()
    }

    /// The part of the calling thread. Once per thread, inside of the runtime. `admit` decides
    /// about every client that wants to connect.
    pub fn local(&self, ctx: &ThreadCtx, admit: impl Fn(&Attempt) -> Verdict + 'static) -> io::Result<Endpoint> {
        let accepting = Accepting {
            server: self.server.clone(),
            admit: Box::new(admit),
            handshakes: Cell::default(),
            ready: RefCell::default(),
            is_ready: Notify::default(),
            is_over: Cell::default(),
        };
        Ok(Endpoint { inner: Inner::start(self.shared.clone(), ctx.index, Some(accepting))? })
    }
}

/// A client that wants to connect.
#[derive(Debug, Clone, Copy)]
pub struct Attempt {
    pub from: SocketAddr,
    /// Our address that it talks to.
    pub to: SocketAddr,
    /// It has shown that it receives what is sent to this address.
    pub proven: bool,
    /// Handshakes of this thread that are under way.
    pub handshakes: usize,
}

/// What becomes of an [`Attempt`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Accept,
    /// The client is asked to show that its address is its own, and may try again then. One that
    /// has done so is accepted.
    Retry,
    /// The client hears that it is refused.
    Refuse,
    /// No answer.
    Ignore,
}

/// A client that was let in, and whose handshake has come to nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failed {
    pub from: SocketAddr,
    /// Our address that it talked to.
    pub to: SocketAddr,
    pub why: Lost,
}

/// After [`Endpoint::close`], the time for the handshakes that have begun.
const LAST_HANDSHAKES: Duration = Duration::from_secs(3);
/// A client that comes just after it gets no answer yet. It asks again within a second or so, and
/// then the process that replaces this one hears it, if there is one.
const UNDECIDED: Duration = Duration::from_millis(200);

/// The part of a [`Listener`] that belongs to one thread. When it is dropped, clients are refused
/// from then on, and the connections that exist go on.
pub struct Endpoint {
    inner: Rc<Inner>,
}

impl Endpoint {
    /// The next client whose handshake is over, one way or the other. `None` after
    /// [`Endpoint::close`], when there will be no more.
    pub async fn accept(&self) -> Option<Result<Connection, Failed>> {
        let accepting = self.accepting();
        loop {
            let next = accepting.ready.borrow_mut().pop_front();
            if next.is_some() {
                return next;
            }
            match self.inner.closed_at() {
                None => accepting.is_ready.wait().await,
                Some(_) if accepting.handshakes.get() == 0 => return None,
                Some(at) => {
                    let left = (at + LAST_HANDSHAKES).saturating_duration_since(rt::now());
                    rt::timeout(left, accepting.is_ready.wait()).await.ok()?;
                }
            }
        }
    }

    /// Lets no more clients in. Those whose handshake has begun still come from
    /// [`Endpoint::accept`]: they do not know that they were too late.
    pub fn close(&self) {
        self.inner.close();
        self.accepting().is_ready.notify();
    }

    fn accepting(&self) -> &Accepting {
        self.inner.accepting.as_ref().expect("made by Listener::local")
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.inner.shared.addr
    }

    /// The connections that this thread still knows, also those that are ending.
    pub fn connections(&self) -> usize {
        self.inner.count.get()
    }
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        self.inner.close();
        self.accepting().is_over.set(true);
        drop(self.accepting().ready.take()); // each of them tells its client
    }
}

pub(crate) struct Accepting {
    pub server: Arc<ServerConfig>,
    admit: Box<dyn Fn(&Attempt) -> Verdict>,
    handshakes: Cell<usize>,
    /// What nobody has taken yet from [`Endpoint::accept`].
    ready: RefCell<VecDeque<Result<Connection, Failed>>>,
    is_ready: Notify,
    /// Nobody will accept them.
    is_over: Cell<bool>,
}

impl Accepting {
    fn verdict(&self, attempt: &Attempt, settings: &Settings) -> Verdict {
        if attempt.handshakes >= settings.handshakes {
            return Verdict::Ignore;
        }
        match (self.admit)(attempt) {
            Verdict::Accept if attempt.handshakes >= settings.retry_from => Verdict::Retry,
            verdict => verdict,
        }
    }
}

impl Inner {
    /// Decides about a client at once, so that it takes no memory before it is let in.
    pub fn decide(self: &Rc<Self>, incoming: Incoming, out: &mut Vec<u8>) {
        let mut quic = self.quic.borrow_mut();
        let Some(accepting) = &self.accepting else { return quic.ignore(incoming) };
        let attempt = Attempt {
            from: incoming.remote_address(),
            to: self.local_addr(incoming.local_ip()),
            proven: incoming.remote_address_validated(),
            handshakes: accepting.handshakes.get() + accepting.ready.borrow().len(),
        };
        let settings = &self.shared.settings;
        let verdict = match self.closed_at() {
            None => accepting.verdict(&attempt, settings),
            Some(at) if self.is_replaced() || rt::now() < at + UNDECIDED => Verdict::Ignore,
            Some(_) => Verdict::Refuse,
        };
        out.clear();
        match verdict {
            Verdict::Retry if !attempt.proven => match quic.retry(incoming, out) {
                Ok(t) => self.answer(&t, out),
                Err(e) => quic.ignore(e.into_incoming()),
            },
            Verdict::Accept | Verdict::Retry => match quic.accept(incoming, rt::now(), out, None) {
                Ok((handle, connection)) => {
                    drop(quic);
                    accepting.handshakes.set(accepting.handshakes.get() + 1);
                    rt::spawn(self.clone().let_in(self.add(handle, connection), attempt));
                }
                Err(e) => {
                    if let Some(t) = e.response {
                        self.answer(&t, out);
                    }
                }
            },
            Verdict::Refuse => {
                let t = quic.refuse(incoming, out);
                self.answer(&t, out);
            }
            Verdict::Ignore => quic.ignore(incoming),
        }
    }

    async fn let_in(self: Rc<Self>, link: Rc<Link>, Attempt { from, to, .. }: Attempt) {
        let connected = handshake(link, rt::now() + self.shared.settings.handshake_timeout).await;
        let Some(accepting) = &self.accepting else { return };
        accepting.handshakes.set(accepting.handshakes.get() - 1);
        if !accepting.is_over.get() {
            accepting.ready.borrow_mut().push_back(connected.map_err(|why| Failed { from, to, why }));
        }
        accepting.is_ready.notify(); // or there is one less to wait for
    }
}
