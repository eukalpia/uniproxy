//! Clients that want to connect: who is let in, and the connections that are ready.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::Arc;

use quinn_proto::{Incoming, ServerConfig};
use uniproxy_io::Sock;
use uniproxy_io::sock::{self, ListenOpts};
use uniproxy_rt::{self as rt, ThreadCtx};

use crate::connection::Connection;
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
        Ok(Listener { shared: Arc::new(shared), server })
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

    /// The part of the calling thread. Once per thread, inside of the runtime. `admit` decides
    /// about every client that wants to connect.
    pub fn local(&self, ctx: &ThreadCtx, admit: impl Fn(&Attempt) -> Verdict + 'static) -> io::Result<Endpoint> {
        let accepting = Accepting {
            server: self.server.clone(),
            admit: Box::new(admit),
            handshakes: Cell::default(),
            ready: RefCell::default(),
            is_ready: Notify::default(),
        };
        Ok(Endpoint { inner: Inner::start(self.shared.clone(), ctx.index, Some(accepting))? })
    }
}

/// A client that wants to connect.
#[derive(Debug, Clone, Copy)]
pub struct Attempt {
    pub from: SocketAddr,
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

/// The part of a [`Listener`] that belongs to one thread. When it is dropped, clients are refused
/// from then on, and the connections that exist go on.
pub struct Endpoint {
    inner: Rc<Inner>,
}

impl Endpoint {
    /// The next client whose handshake is complete.
    pub async fn accept(&self) -> Connection {
        let accepting = self.inner.accepting.as_ref().expect("made by Listener::local");
        loop {
            let next = accepting.ready.borrow_mut().pop_front();
            match next {
                Some(connection) => return connection,
                None => accepting.is_ready.wait().await,
            }
        }
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.inner.shared.addr
    }
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        self.inner.close();
        let left = self.inner.accepting.as_ref().map(|a| a.ready.take());
        drop(left); // each of them tells its client
    }
}

pub(crate) struct Accepting {
    pub server: Arc<ServerConfig>,
    admit: Box<dyn Fn(&Attempt) -> Verdict>,
    handshakes: Cell<usize>,
    /// Connections that nobody has accepted yet.
    ready: RefCell<VecDeque<Connection>>,
    is_ready: Notify,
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
            proven: incoming.remote_address_validated(),
            handshakes: accepting.handshakes.get() + accepting.ready.borrow().len(),
        };
        let settings = &self.shared.settings;
        let verdict = if self.is_closed() { Verdict::Refuse } else { accepting.verdict(&attempt, settings) };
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
                    rt::spawn(self.clone().let_in(self.add(handle, connection)));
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

    async fn let_in(self: Rc<Self>, link: Rc<Link>) {
        let connected = handshake(link, rt::now() + self.shared.settings.handshake_timeout).await;
        let Some(accepting) = &self.accepting else { return };
        accepting.handshakes.set(accepting.handshakes.get() - 1);
        if let Ok(connection) = connected
            && !self.is_closed()
        {
            accepting.ready.borrow_mut().push_back(connection);
            accepting.is_ready.notify();
        }
    }
}
