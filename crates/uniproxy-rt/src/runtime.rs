//! Thread-per-core runtime: N threads, each with its own executor and driver.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use uniproxy_addr::Addr;
use uniproxy_io::Sock;
use uniproxy_io::sock::{self, ListenOpts, StreamOpts};
use uniproxy_io::unix::SocketFile;

use crate::channel::{Receiver, Sender, channel};
use crate::close::{CloseHandle, Closing};
use crate::exec::{block_on, spawn};
use crate::net::{TcpListener, TcpStream};

/// Runs `work` in an event loop on a thread of its own, for what takes long now and then and is not
/// for clients: those of the [`Runtime`] do not wait for it. The watchdog watches it as well. There is
/// one such thread in a process.
pub fn beside<F: Future<Output = ()>>(name: &str, work: impl FnOnce() -> F + Send + 'static) -> io::Result<()> {
    let body = move || {
        block_on(async move {
            spawn(crate::overload::beat_beside());
            work().await
        });
    };
    std::thread::Builder::new().name(name.to_owned()).spawn(body).map(drop)
}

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
        let (mut socks, file, of_master) = match uniproxy_io::inherit::take(addr) {
            Some(inherited) => (inherited, None, Some(addr)),
            None => (sock::open(addr, n, opts)?, SocketFile::of(addr), None),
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
        Ok(SharedListener { inner: Arc::new(inner), accepted, close: CloseHandle::of(of_master) })
    }
}

/// An accepted connection handed from the accepting thread to another one.
pub struct Handoff {
    sock: Sock,
    peer: Addr,
    _room: Room,
}

/// Connections that are accepted and that nobody has taken, at most, for each thread. The others wait
/// with the kernel, as where every thread has a socket of its own: a proxy that is full must not
/// collect them.
const MOST_HANDED: usize = 32;

/// The place of one of them. It is free again when this is dropped.
struct Room(Sender<()>);

impl Drop for Room {
    fn drop(&mut self) {
        self.0.send(());
    }
}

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
    close: CloseHandle,
}

impl SharedListener {
    pub fn local_addr(&self) -> Addr {
        match &*self.inner {
            Inner::PerThread { addr, .. } | Inner::Distributed { addr, .. } => *addr,
        }
    }

    pub fn close_handle(&self) -> CloseHandle {
        self.close.clone()
    }

    /// This thread's accept side. Call once per thread, inside [`Runtime::run`].
    pub fn local(&self, ctx: &ThreadCtx) -> LocalAccept {
        match &*self.inner {
            Inner::PerThread { socks, .. } => {
                let s = socks.lock().unwrap()[ctx.index].take().expect("local() called twice on a thread");
                LocalAccept::Closable(TcpListener::from_sock(s).with_accepted(self.accepted), self.close.watch())
            }
            Inner::Distributed { sock, txs, rxs, .. } => {
                if ctx.index == 0 {
                    let (s, file) = sock.lock().unwrap().take().expect("local() called twice on thread 0");
                    let txs = txs.lock().unwrap().take().expect("senders");
                    spawn(distribute(TcpListener::from_sock(s).with_accepted(self.accepted), txs, file, self.close.watch()));
                }
                let rx = rxs.lock().unwrap()[ctx.index].take().expect("local() called twice on a thread");
                LocalAccept::Handed(rx)
            }
        }
    }
}

/// Accepts on thread 0 and deals connections round-robin. The file goes when the listener does.
async fn distribute(l: TcpListener, txs: Vec<Sender<Handoff>>, _file: Option<SocketFile>, closing: Closing) {
    let mut next = 0usize;
    let (back, places) = channel();
    let mut free = MOST_HANDED * txs.len();
    loop {
        match free.checked_sub(1) {
            Some(less) => free = less,
            None if closing.until(pin!(places.recv())).await.is_none() => return,
            None => {}
        }
        let got = closing.until(pin!(l.accept())).await;
        // Graceful shutdown or a close: stop accepting; dropping the listener closes the port.
        let Some(got) = got else { return };
        match got {
            Ok((s, peer)) => {
                txs[next].send(Handoff { sock: s.into_sock(), peer, _room: Room(back.clone()) });
                next = (next + 1) % txs.len();
            }
            Err(e) => {
                free += 1;
                accept_backoff(&e).await
            }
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
    /// Of a listener that [`SharedListener::close_handle`] can close.
    Closable(TcpListener, Closing),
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
    /// ([`crate::begin_shutdown`]) or the listener is closed, so accept loops stop taking new
    /// connections.
    pub async fn accept_until_shutdown(&self) -> Option<(TcpStream, Addr)> {
        let next = pin!(self.accept());
        let next = match self {
            LocalAccept::Own(_) => crate::until_shutdown(next).await?,
            LocalAccept::Closable(_, closing) => closing.until(next).await?,
            // These have been accepted already and must not be dropped. No more of them come once the
            // distributor has stopped, for the same reasons.
            LocalAccept::Handed(_) => next.await,
        };
        next.ok()
    }

    /// Next connection for this thread. Resource errors (EMFILE, …) are retried after a
    /// pause rather than returned, so an accept loop never spins.
    pub async fn accept(&self) -> io::Result<(TcpStream, Addr)> {
        match self {
            LocalAccept::Own(l) | LocalAccept::Closable(l, _) => loop {
                match l.accept().await {
                    Ok(v) => return Ok(v),
                    Err(e) => accept_backoff(&e).await,
                }
            },
            LocalAccept::Handed(rx) => match rx.recv().await {
                Some(Handoff { sock, peer, .. }) => Ok((TcpStream::from_sock(sock), peer)),
                None => Err(io::Error::new(io::ErrorKind::NotConnected, "listener closed")),
            },
        }
    }
}
