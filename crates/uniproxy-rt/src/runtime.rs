//! Thread-per-core runtime: N threads, each with its own executor and driver.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use uniproxy_addr::Addr;
use uniproxy_io::Sock;
use uniproxy_io::sock::{self, ListenOpts, StreamOpts};
use uniproxy_io::unix::SocketFile;

use crate::channel::{Receiver, Sender, channel};
use crate::exec::{block_on, spawn};
use crate::net::{TcpListener, TcpStream};

/// Which thread a closure passed to [`Runtime::run`] is running on.
#[derive(Debug, Clone, Copy)]
pub struct ThreadCtx {
    pub index: usize,
    pub threads: usize,
}

/// Configuration for a set of event-loop threads.
#[derive(Debug)]
pub struct Runtime {
    threads: usize,
}

impl Runtime {
    pub fn new(threads: usize) -> Runtime {
        assert!(threads > 0, "runtime needs at least one thread");
        Runtime { threads }
    }

    /// Starts one thread per index, runs `f(ctx)` to completion on each, and waits for all.
    /// A panic on any thread is re-raised here after the others finish.
    pub fn run<F, Fut>(self, f: F) -> io::Result<()>
    where
        F: Fn(ThreadCtx) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()>,
    {
        let f = Arc::new(f);
        let mut handles = Vec::with_capacity(self.threads);
        for index in 0..self.threads {
            let f = f.clone();
            let ctx = ThreadCtx { index, threads: self.threads };
            handles.push(
                std::thread::Builder::new()
                    .name(format!("uniproxy-{index}"))
                    .spawn(move || {
                        crate::overload::start_watchdog();
                        let index = ctx.index;
                        block_on(async move {
                            crate::spawn(crate::overload::monitor(ctx.index, ctx.threads));
                            f(ctx).await
                        });
                        crate::overload::unwatch(index);
                    })?,
            );
        }
        let mut panic = None;
        for h in handles {
            if let Err(p) = h.join() {
                panic.get_or_insert(p);
            }
        }
        if let Some(p) = panic {
            std::panic::resume_unwind(p);
        }
        Ok(())
    }

    /// Opens a listener shared by all threads.
    ///
    /// Linux / FreeBSD: one `SO_REUSEPORT` socket per thread, the kernel spreads
    /// connections. Elsewhere (macOS): thread 0 accepts and hands sockets to threads
    /// round-robin, so thread 0 must call [`SharedListener::local`] for anyone to accept. A unix
    /// socket is one everywhere: it is shared in the second way.
    pub fn listen(&self, addr: SocketAddr) -> io::Result<SharedListener> {
        self.listen_with(addr.into(), &ListenOpts::default(), StreamOpts::default())
    }

    /// Like [`Runtime::listen`] with listener options `opts` (applied when the socket is
    /// created, unless the supervisor already opened it) and connection options `accepted`
    /// applied to every connection taken.
    pub fn listen_with(
        &self,
        addr: Addr,
        opts: &ListenOpts,
        accepted: StreamOpts,
    ) -> io::Result<SharedListener> {
        let n = self.threads;
        // Sockets opened by the supervisor and inherited: never bind again (the master keeps
        // them open across worker restarts and reloads).
        let (mut socks, file) = match uniproxy_io::inherit::take(addr) {
            Some(inherited) => (inherited, None),
            None => (sock::open(addr, n, opts)?, SocketFile::of(addr)),
        };
        // Port 0 has become a port.
        let addr = sock::bound_to(&socks[0]).unwrap_or(addr);
        let inner = if sock::is_spread(addr) {
            let opened = socks.len();
            for i in opened..n {
                // Inherited, but too few: accepting on one socket from several threads is safe
                // (the losers see EAGAIN).
                socks.push(socks[i % opened].try_clone()?);
            }
            socks.truncate(n);
            Inner::PerThread { socks: Mutex::new(socks.into_iter().map(Some).collect()), addr }
        } else {
            let (txs, rxs): (Vec<_>, Vec<_>) = (0..n).map(|_| channel::<Handoff>()).unzip();
            Inner::Distributed {
                sock: Mutex::new(Some((socks.swap_remove(0), file))),
                txs: Mutex::new(Some(txs)),
                rxs: Mutex::new(rxs.into_iter().map(Some).collect()),
                addr,
            }
        };
        Ok(SharedListener { inner: Arc::new(inner), accepted })
    }
}

/// An accepted connection handed from the accepting thread to another one.
type Handoff = (Sock, Addr);

enum Inner {
    PerThread {
        socks: Mutex<Vec<Option<Sock>>>,
        addr: Addr,
    },
    Distributed {
        /// With the file of a unix socket that this process has opened.
        sock: Mutex<Option<(Sock, Option<SocketFile>)>>,
        txs: Mutex<Option<Vec<Sender<Handoff>>>>,
        rxs: Mutex<Vec<Option<Receiver<Handoff>>>>,
        addr: Addr,
    },
}

/// A listener every runtime thread accepts from. Cheap to clone.
#[derive(Clone)]
pub struct SharedListener {
    inner: Arc<Inner>,
    accepted: StreamOpts,
}

impl SharedListener {
    pub fn local_addr(&self) -> Addr {
        match &*self.inner {
            Inner::PerThread { addr, .. } | Inner::Distributed { addr, .. } => *addr,
        }
    }

    /// This thread's accept side. Call once per thread, inside [`Runtime::run`].
    pub fn local(&self, ctx: &ThreadCtx) -> LocalAccept {
        match &*self.inner {
            Inner::PerThread { socks, .. } => {
                let s = socks.lock().unwrap()[ctx.index].take().expect("local() called twice on a thread");
                LocalAccept::Own(TcpListener::from_sock(s).with_accepted(self.accepted.clone()))
            }
            Inner::Distributed { sock, txs, rxs, .. } => {
                if ctx.index == 0 {
                    let (s, file) = sock.lock().unwrap().take().expect("local() called twice on thread 0");
                    let txs = txs.lock().unwrap().take().expect("senders");
                    spawn(distribute(TcpListener::from_sock(s).with_accepted(self.accepted.clone()), txs, file));
                }
                let rx = rxs.lock().unwrap()[ctx.index].take().expect("local() called twice on a thread");
                LocalAccept::Handed(rx)
            }
        }
    }
}

/// Accepts on thread 0 and deals connections round-robin. The file goes when the listener does.
async fn distribute(l: TcpListener, txs: Vec<Sender<Handoff>>, _file: Option<SocketFile>) {
    let mut next = 0usize;
    loop {
        let mut acc = std::pin::pin!(l.accept());
        let mut stop = std::pin::pin!(crate::wait_shutdown());
        let got = std::future::poll_fn(|cx| {
            use std::future::Future;
            // An accepted connection first: dropping it would reset the client.
            if let std::task::Poll::Ready(v) = acc.as_mut().poll(cx) {
                return std::task::Poll::Ready(Some(v));
            }
            if stop.as_mut().poll(cx).is_ready() {
                return std::task::Poll::Ready(None);
            }
            std::task::Poll::Pending
        })
        .await;
        // Graceful shutdown: stop accepting; dropping the listener closes the port.
        let Some(got) = got else { return };
        match got {
            Ok((s, peer)) => {
                txs[next].send((s.into_sock(), peer));
                next = (next + 1) % txs.len();
            }
            Err(e) => accept_backoff(&e).await,
        }
    }
}

/// Out of descriptors or memory: pause the listener instead of spinning (as HAProxy
/// does with its listener queue). Other errors get a short pause too.
async fn accept_backoff(e: &io::Error) {
    let resource = matches!(
        e.raw_os_error(),
        Some(libc::EMFILE) | Some(libc::ENFILE) | Some(libc::ENOBUFS) | Some(libc::ENOMEM)
    );
    crate::time::sleep(Duration::from_millis(if resource { 100 } else { 10 })).await;
}


/// One thread's view of a [`SharedListener`].
pub enum LocalAccept {
    Own(TcpListener),
    Handed(Receiver<Handoff>),
}

impl From<TcpListener> for LocalAccept {
    fn from(l: TcpListener) -> LocalAccept {
        LocalAccept::Own(l)
    }
}

/// Accept loops still running in the process ([`AcceptLoop`] guards). A graceful shutdown
/// is complete only when this and the open connections are both zero: an accept loop may
/// still hold connections that were accepted but not yet handed to a handler.
static ACCEPT_LOOPS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Accept loops still running.
pub fn accept_loops() -> usize {
    ACCEPT_LOOPS.load(std::sync::atomic::Ordering::Acquire)
}

/// Counts an accept loop while alive.
pub struct AcceptLoop(());

impl AcceptLoop {
    pub fn enter() -> AcceptLoop {
        ACCEPT_LOOPS.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        AcceptLoop(())
    }
}

impl Drop for AcceptLoop {
    fn drop(&mut self) {
        ACCEPT_LOOPS.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

impl LocalAccept {
    /// Like [`LocalAccept::accept`], but `None` once a graceful shutdown starts
    /// ([`crate::begin_shutdown`]), so accept loops stop taking new connections.
    pub async fn accept_until_shutdown(&self) -> Option<io::Result<(TcpStream, Addr)>> {
        // Handed connections were already accepted by the distributor: never drop them. The
        // distributor stops at shutdown and closes the channel; until then, keep draining it.
        if let LocalAccept::Handed(rx) = self {
            return rx.recv().await.map(|(s, peer)| Ok((TcpStream::from_sock(s), peer)));
        }
        let mut acc = std::pin::pin!(self.accept());
        let mut stop = std::pin::pin!(crate::wait_shutdown());
        std::future::poll_fn(|cx| {
            use std::future::Future;
            // A connection the kernel already gave us comes first: dropping it would reset it.
            if let std::task::Poll::Ready(v) = acc.as_mut().poll(cx) {
                return std::task::Poll::Ready(Some(v));
            }
            if stop.as_mut().poll(cx).is_ready() {
                return std::task::Poll::Ready(None);
            }
            std::task::Poll::Pending
        })
        .await
    }

    /// Next connection for this thread. Resource errors (EMFILE, …) are retried after a
    /// pause rather than returned, so an accept loop never spins.
    pub async fn accept(&self) -> io::Result<(TcpStream, Addr)> {
        match self {
            LocalAccept::Own(l) => loop {
                match l.accept().await {
                    Ok(v) => return Ok(v),
                    Err(e) => accept_backoff(&e).await,
                }
            },
            LocalAccept::Handed(rx) => match rx.recv().await {
                Some((s, peer)) => Ok((TcpStream::from_sock(s), peer)),
                None => Err(io::Error::new(io::ErrorKind::NotConnected, "listener closed")),
            },
        }
    }
}
