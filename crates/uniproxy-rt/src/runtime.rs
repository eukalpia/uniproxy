//! Thread-per-core runtime: N threads, each with its own executor and driver.

use std::future::{Future, poll_fn};
use std::io;
use std::net::SocketAddr;
use std::pin::pin;
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::Duration;

use uniproxy_addr::Addr;
use uniproxy_io::Sock;
use uniproxy_io::sock::{self, ListenOpts, StreamOpts};
use uniproxy_io::unix::SocketFile;

use crate::balance::{self, Chooser, Given, Hatches, Place};
use crate::channel::{Receiver, Sender, channel};
use crate::close::{CloseHandle, Closing};
use crate::exec::{block_on, spawn};
use crate::net::{TcpListener, TcpStream};

/// Runs `work` in an event loop on a thread of its own, for what takes long now and then and is not
/// for clients: those of the [`Runtime`] do not wait for it. Each call gets its own thread watched
/// independently by the watchdog.
pub fn beside<F: Future<Output = ()>>(name: &str, work: impl FnOnce() -> F + Send + 'static) -> io::Result<()> {
    let thread_name = name.to_owned();
    let body = move || {
        let watch = crate::overload::BesideWatch::enter(&thread_name);
        let slot = watch.slot();
        block_on(async move {
            spawn(crate::overload::beat_beside(slot));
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
                        balance::begin(index);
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
    /// connections, and a thread that has more than another gives its new ones away (see [`crate::spread`]).
    /// Elsewhere (macOS): thread 0 accepts and hands sockets to the threads, so thread 0 must call
    /// [`SharedListener::local`] for anyone to accept. A unix socket is one everywhere: it is shared in the
    /// second way.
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
            Inner::per_thread(socks, addr)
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
    place: Option<Place>,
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
        hatches: Arc<Hatches>,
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

impl Inner {
    fn per_thread(socks: Vec<Sock>, addr: Addr) -> Inner {
        Inner::PerThread { hatches: Arc::new(Hatches::new(socks.len())), socks: Mutex::new(socks.into_iter().map(Some).collect()), addr }
    }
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

    /// This thread's accept side. Call once per thread, inside [`Runtime::run`], and on every thread of
    /// the runtime that has opened it: nobody else takes the connections that a thread is dealt.
    pub fn local(&self, ctx: &ThreadCtx) -> LocalAccept {
        match &*self.inner {
            Inner::PerThread { socks, hatches, .. } => {
                let s = socks.lock().unwrap()[ctx.index].take().expect("local() called twice on a thread");
                hatches.open(ctx.index);
                LocalAccept::Shared(Box::new(Shared {
                    own: TcpListener::from_sock(s).with_accepted(self.accepted),
                    closing: self.close.watch(),
                    hatches: hatches.clone(),
                    chooser: Chooser::new(ctx.index),
                    index: ctx.index,
                }))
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

/// Accepts on thread 0 and deals the connections out. The file goes when the listener does.
async fn distribute(l: TcpListener, txs: Vec<Sender<Handoff>>, _file: Option<SocketFile>, closing: Closing) {
    let mut next = txs.len() - 1; // the first one is for thread 0
    let (back, places) = channel();
    let mut free = MOST_HANDED * txs.len();
    loop {
        match free.checked_sub(1) {
            Some(less) => free = less,
            None if closing.until(pin!(places.recv())).await.is_none() => return,
            None => {}
        }
        let got = closing.until(pin!(l.next())).await;
        // Graceful shutdown or a close: stop accepting; dropping the listener closes the port.
        let Some(got) = got else { return };
        match got {
            Ok((s, peer)) => {
                next = balance::next_of(txs.len(), next);
                txs[next].send(Handoff { sock: s, peer, place: Place::on(next), _room: Room(back.clone()) });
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
    /// Of a listener with a socket for each thread.
    Shared(Box<Shared>),
    Handed(Receiver<Handoff>),
}

/// The accept loop of one thread, beside those of the others.
pub struct Shared {
    own: TcpListener,
    /// [`SharedListener::close_handle`] can close it.
    closing: Closing,
    hatches: Arc<Hatches>,
    chooser: Chooser,
    index: usize,
}

impl Shared {
    async fn accept(&self) -> (TcpStream, Addr) {
        loop {
            let own = {
                let mut own = pin!(self.own.next());
                let next = poll_fn(|cx| match own.as_mut().poll(cx) {
                    Poll::Ready(got) => Poll::Ready(Ok(got)),
                    // (Nothing has been accepted that would be lost with `own`.)
                    Poll::Pending => self.hatches.poll(self.index, cx).map(Err),
                });
                match next.await {
                    Ok(own) => own,
                    Err(given) => return stream(given),
                }
            };
            match own {
                Ok((sock, peer)) => {
                    if let Some((sock, peer)) = self.chooser.keep(&self.hatches, sock, peer) {
                        return (TcpStream::accepted(sock, Place::here()), peer);
                    }
                }
                Err(e) => accept_backoff(&e).await,
            }
        }
    }
}

/// Nobody serves what comes now.
impl Drop for Shared {
    fn drop(&mut self) {
        while self.hatches.close(self.index).is_some() {}
    }
}

fn stream(Given { sock, peer, place }: Given) -> (TcpStream, Addr) {
    (TcpStream::accepted(sock, place), peer)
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
            LocalAccept::Shared(shared) => match shared.closing.until(next).await {
                Some(next) => next,
                // What the others have given is served, one after the other, and no more comes.
                None => return shared.hatches.close(shared.index).map(stream),
            },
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
            LocalAccept::Shared(shared) => Ok(shared.accept().await),
            LocalAccept::Own(l) => loop {
                match l.accept().await {
                    Ok(v) => return Ok(v),
                    Err(e) => accept_backoff(&e).await,
                }
            },
            LocalAccept::Handed(rx) => match rx.recv().await {
                Some(Handoff { sock, peer, place, .. }) => Ok((TcpStream::accepted(sock, place), peer)),
                None => Err(io::Error::new(io::ErrorKind::NotConnected, "listener closed")),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write as _};
    use std::net::TcpStream as Client;
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

    use super::*;

    const THREADS: usize = 4;

    /// The threads of a runtime count their clients in the same places as those of any other one.
    static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

    /// Every client is greeted with the number of the thread that has it, and kept. All of them come to
    /// thread 0: the others listen elsewhere.
    fn serve_all_from_one() -> (SocketAddr, CloseHandle, std::thread::JoinHandle<()>) {
        let open = || sock::open("127.0.0.1:0".parse().unwrap(), 1, &ListenOpts::default()).unwrap().swap_remove(0);
        let socks: Vec<Sock> = (0..THREADS).map(|_| open()).collect();
        let addr = sock::local_addr(&socks[0]).unwrap();
        let shared = SharedListener { inner: Arc::new(Inner::per_thread(socks, addr.into())), accepted: StreamOpts::default(), close: CloseHandle::of(None) };
        let close = shared.close_handle();
        let threads = std::thread::spawn(move || {
            let serve = move |ctx: ThreadCtx| {
                let accept = shared.local(&ctx);
                async move {
                    let mut kept = Vec::new();
                    while let Some((client, _)) = accept.accept_until_shutdown().await {
                        let hello = uniproxy_buf::Buf::from_vec(vec![b'0' + ctx.index as u8]);
                        client.send_all(hello).await.0.unwrap();
                        kept.push(client);
                    }
                    assert_eq!(balance::served_here() as usize, kept.len());
                }
            };
            Runtime::new(THREADS).run(serve).unwrap();
        });
        (addr, close, threads)
    }

    #[test]
    fn a_thread_that_gets_all_connections_shares_them() {
        let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(|p| p.into_inner());
        let (addr, close, threads) = serve_all_from_one();
        let mut clients = Vec::new();
        let mut counts = [0; THREADS];
        for _ in 0..400 {
            let mut client = Client::connect(addr).unwrap();
            let mut by = [0];
            client.read_exact(&mut by).unwrap();
            counts[usize::from(by[0] - b'0')] += 1;
            clients.push(client);
        }
        assert!(counts.iter().all(|n| (85..=115).contains(n)), "{counts:?}");
        close.close();
        threads.join().unwrap();
    }

    /// Whether the other end of a silent connection is there. When a port closes, Linux drops connections
    /// that are not quite open yet, and does not tell the client, who hears of it when he sends something.
    fn is_there(client: &mut Client) -> bool {
        client.write_all(&[0]).is_ok() && !matches!(client.read(&mut [0]), Err(e) if e.kind() == io::ErrorKind::ConnectionReset)
    }

    #[test]
    fn what_a_thread_has_been_given_is_served_when_the_listener_closes() {
        let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(|p| p.into_inner());
        for _ in 0..5 {
            let (addr, close, threads) = serve_all_from_one();
            let greeted = Arc::new(AtomicUsize::new(0));
            let clients: Vec<_> = (0..8)
                .map(|_| {
                    let greeted = Arc::clone(&greeted);
                    std::thread::spawn(move || {
                        // (Not without end: each takes a port of this machine for a while.)
                        for _ in 0..50 {
                            let Ok(mut client) = Client::connect(addr) else { break };
                            client.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
                            match client.read(&mut [0]) {
                                Ok(0) => panic!("it was accepted, and nobody served it"),
                                Ok(_) => _ = greeted.fetch_add(1, Relaxed),
                                Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {
                                    assert!(!is_there(&mut client), "it was accepted, and nobody says anything");
                                    break;
                                }
                                // Nobody had accepted it.
                                Err(_) => break,
                            }
                        }
                    })
                })
                .collect();
            let began = std::time::Instant::now();
            while greeted.load(Relaxed) == 0 {
                assert!(began.elapsed() < Duration::from_secs(10), "nobody is served");
                std::thread::yield_now();
            }
            std::thread::sleep(Duration::from_millis(3));
            close.close();
            threads.join().unwrap();
            clients.into_iter().for_each(|c| c.join().unwrap());
        }
    }

    #[test]
    fn multiple_beside_threads_are_isolated_from_each_other() {
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let (fast_tx, fast_rx) = std::sync::mpsc::channel();
        // Thread A blocks its event loop for 300ms (simulating a heavy/stalled admin request).
        beside("beside-slow", move || async move {
            let _ = started_tx.send(());
            std::thread::sleep(Duration::from_millis(300));
            let _ = done_tx.send(());
        })
        .unwrap();
        started_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        // Thread B (simulating health checks / peers) must finish immediately while Thread A stalls.
        let begin = std::time::Instant::now();
        beside("beside-fast", move || async move {
            crate::sleep(Duration::from_millis(10)).await;
            let _ = fast_tx.send(());
        })
        .unwrap();
        fast_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(begin.elapsed() < Duration::from_millis(200), "fast beside thread stalled behind slow one");
        done_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    }
}
