//! Completion-model driver on top of a readiness poller (kqueue / epoll).
//!
//! The caller submits operations with a [`Token`] and gets [`Completion`]s back from
//! [`Driver::poll`]. Readiness backends emulate completion semantics:
//!
//! - every socket is registered once, edge-triggered, for both directions;
//! - each fd slot remembers whether it is believed readable / writable and holds at most
//!   one pending read-side op (accept / recv) and one write-side op (send / connect);
//! - syscalls run only inside `poll()`, never at submission. So a [`Driver::cancel`] that
//!   happens before the next `poll()` is lossless: no bytes were read on behalf of an
//!   operation nobody will see.
//!
//! Stale events after fd reuse are filtered by a per-slot generation number carried in
//! the event key (the same trick HAProxy uses in its pollers).

use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};
use std::io;
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, RawFd};
use std::time::Duration;

use uniproxy_buf::Buf;

use crate::sock::{self, Sock};
use crate::sys::{self, cvt, cvt_size};

#[cfg(any(target_os = "macos", target_os = "freebsd"))]
use crate::kqueue::Poller;
#[cfg(target_os = "linux")]
use crate::epoll::Poller;

#[cfg(any(target_os = "macos", target_os = "freebsd"))]
pub use crate::kqueue::Notifier;
#[cfg(target_os = "linux")]
pub use crate::epoll::Notifier;

/// Identifies one submitted operation. Chosen by the caller; must never be reused.
pub type Token = u64;

/// A finished operation.
#[derive(Debug)]
pub struct Completion {
    pub token: Token,
    pub op: Op,
}

/// Connections taken from a listener in one go. One at a time would mean one per turn of the
/// event loop: a busy thread would take only a few hundred new connections a second, and the
/// rest would wait. (HAProxy has `tune.maxaccept` for the same.)
pub const ACCEPT_BATCH: usize = 32;

/// Result of an operation. Buffers always come back to the caller.
#[derive(Debug)]
pub enum Op {
    /// At least one connection, at most [`ACCEPT_BATCH`].
    Accept(io::Result<Vec<(Sock, SocketAddr)>>),
    /// Bytes appended to the buffer's data (`commit` already done). `Ok(0)` is EOF.
    Recv(io::Result<usize>, Buf),
    /// Bytes written from `buf.as_slice()`. The driver does not `advance` the buffer.
    Send(io::Result<usize>, Buf),
    Connect(io::Result<()>),
}

/// Readiness reported by a poller for one registered fd.
pub(crate) struct Event {
    pub key: u64,
    pub readable: bool,
    pub writable: bool,
}

/// Event key reserved for the cross-thread notifier.
pub(crate) const NOTIFY_KEY: u64 = u64::MAX;

fn key(fd: RawFd, gen_: u32) -> u64 {
    (u64::from(gen_) << 32) | u64::from(fd as u32)
}

enum ReadOp {
    Accept(Token),
    Recv(Token, Buf),
}

enum WriteOp {
    Send(Token, Buf),
    Connect(Token, ConnectState),
}

enum ConnectState {
    Start(SocketAddr),
    InProgress,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Dir {
    Read,
    Write,
}

#[derive(Default)]
struct FdState {
    gen_: u32,
    registered: bool,
    readable: bool,
    writable: bool,
    dirty: bool,
    read: Option<ReadOp>,
    write: Option<WriteOp>,
}

/// Tokens are unique counters, so hashing them is pointless.
#[derive(Default)]
struct IdHasher(u64);

impl Hasher for IdHasher {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = self.0.rotate_left(8) ^ u64::from(b);
        }
    }
    fn write_u64(&mut self, v: u64) {
        self.0 = v;
    }
}

/// One per thread. Not `Send`: the fds it tracks belong to its thread.
pub struct Driver {
    poller: Poller,
    fds: Vec<FdState>,
    tokens: HashMap<Token, (RawFd, Dir), BuildHasherDefault<IdHasher>>,
    dirty: Vec<RawFd>,
    events: Vec<Event>,
    ready: Vec<Completion>,
    _not_send: std::marker::PhantomData<*const ()>,
}

impl Driver {
    pub fn new() -> io::Result<Driver> {
        Ok(Driver {
            poller: Poller::new()?,
            fds: Vec::new(),
            tokens: HashMap::default(),
            dirty: Vec::new(),
            events: Vec::with_capacity(1024),
            ready: Vec::new(),
            _not_send: std::marker::PhantomData,
        })
    }

    /// A handle other threads use to wake this driver's `poll`.
    pub fn notifier(&self) -> Notifier {
        self.poller.notifier()
    }

    /// Accepts the connections that wait on `listener`, or the next one. The accepted sockets
    /// are non-blocking, close-on-exec, with `TCP_NODELAY`.
    pub fn accept(&mut self, listener: &Sock, token: Token) {
        self.submit_read(listener.as_raw_fd(), ReadOp::Accept(token), token);
    }

    /// Receives into `buf.spare_mut()`.
    pub fn recv(&mut self, s: &Sock, buf: Buf, token: Token) {
        self.submit_read(s.as_raw_fd(), ReadOp::Recv(token, buf), token);
    }

    /// Sends `buf.as_slice()`; may write only part of it.
    pub fn send(&mut self, s: &Sock, buf: Buf, token: Token) {
        self.submit_write(s.as_raw_fd(), WriteOp::Send(token, buf), token);
    }

    /// Connects `s` (from [`sock::tcp_for`]) to `addr`.
    pub fn connect(&mut self, s: &Sock, addr: SocketAddr, token: Token) {
        self.submit_write(s.as_raw_fd(), WriteOp::Connect(token, ConnectState::Start(addr)), token);
    }

    /// Drops the pending operation for `token`, if any. Its buffer is freed and no
    /// completion is produced. Unknown or finished tokens are ignored.
    pub fn cancel(&mut self, token: Token) {
        let Some((fd, dir)) = self.tokens.remove(&token) else { return };
        let st = &mut self.fds[fd as usize];
        match dir {
            Dir::Read => {
                if st.read.as_ref().is_some_and(|op| read_token(op) == token) {
                    st.read = None;
                }
            }
            Dir::Write => {
                if st.write.as_ref().is_some_and(|op| write_token(op) == token) {
                    st.write = None;
                }
            }
        }
    }

    /// Forgets `s`: pending operations are dropped without completions and late events
    /// for this fd number are ignored. Call before closing the socket.
    pub fn deregister(&mut self, s: &Sock) {
        let fd = s.as_raw_fd();
        let Some(st) = self.fds.get_mut(fd as usize) else { return };
        if let Some(op) = st.read.take() {
            self.tokens.remove(&read_token(&op));
        }
        if let Some(op) = st.write.take() {
            self.tokens.remove(&write_token(&op));
        }
        if st.registered {
            // Errors here only mean the kernel already forgot the fd.
            let _ = self.poller.deregister(fd);
        }
        st.gen_ = st.gen_.wrapping_add(1);
        st.registered = false;
        st.readable = false;
        st.writable = false;
    }

    /// Runs ready operations, waits up to `timeout` (`None` = forever) for events, and
    /// appends finished operations to `out`. Returns early on a notifier wake-up.
    pub fn poll(&mut self, timeout: Option<Duration>, out: &mut Vec<Completion>) -> io::Result<()> {
        let dirty = std::mem::take(&mut self.dirty);
        for &fd in &dirty {
            self.fds[fd as usize].dirty = false;
            self.run_ops(fd);
        }
        self.dirty = dirty;
        self.dirty.clear();

        let timeout = if self.ready.is_empty() { timeout } else { Some(Duration::ZERO) };
        self.events.clear();
        self.poller.wait(&mut self.events, timeout)?;

        let events = std::mem::take(&mut self.events);
        for ev in &events {
            if ev.key == NOTIFY_KEY {
                continue;
            }
            let fd = (ev.key & 0xffff_ffff) as u32 as RawFd;
            let gen_ = (ev.key >> 32) as u32;
            let Some(st) = self.fds.get_mut(fd as usize) else { continue };
            if !st.registered || st.gen_ != gen_ {
                continue; // stale: the fd was deregistered (and maybe reused) since
            }
            st.readable |= ev.readable;
            st.writable |= ev.writable;
            self.run_ops(fd);
        }
        self.events = events;

        out.append(&mut self.ready);
        Ok(())
    }

    fn slot(&mut self, fd: RawFd) -> &mut FdState {
        let i = fd as usize;
        if i >= self.fds.len() {
            self.fds.resize_with(i + 1, FdState::default);
        }
        &mut self.fds[i]
    }

    fn prepare(&mut self, fd: RawFd) {
        let st = self.slot(fd);
        if !st.registered {
            let k = key(fd, st.gen_);
            st.registered = true;
            // Optimistic: try the syscall first; EAGAIN will clear the flag.
            st.readable = true;
            st.writable = true;
            if let Err(e) = self.poller.register(fd, k) {
                // Leave it to the operation itself to surface a meaningful error.
                debug_assert!(false, "register fd {fd}: {e}");
            }
        }
        let st = &mut self.fds[fd as usize];
        if !st.dirty {
            st.dirty = true;
            self.dirty.push(fd);
        }
    }

    fn submit_read(&mut self, fd: RawFd, op: ReadOp, token: Token) {
        self.prepare(fd);
        let st = &mut self.fds[fd as usize];
        debug_assert!(st.read.is_none(), "second read-side op on fd {fd}");
        st.read = Some(op);
        self.tokens.insert(token, (fd, Dir::Read));
    }

    fn submit_write(&mut self, fd: RawFd, op: WriteOp, token: Token) {
        self.prepare(fd);
        let st = &mut self.fds[fd as usize];
        debug_assert!(st.write.is_none(), "second write-side op on fd {fd}");
        st.write = Some(op);
        self.tokens.insert(token, (fd, Dir::Write));
    }

    fn run_ops(&mut self, fd: RawFd) {
        let st = &mut self.fds[fd as usize];
        if st.readable
            && let Some(op) = st.read.take()
        {
            match do_read(fd, op) {
                Step::Done(c) => {
                    self.tokens.remove(&c.token);
                    self.ready.push(c);
                }
                Step::Again { op, ready } => {
                    let st = &mut self.fds[fd as usize];
                    st.read = Some(op);
                    st.readable = ready;
                }
            }
        }
        let st = &mut self.fds[fd as usize];
        if st.writable
            && let Some(op) = st.write.take()
        {
            match do_write(fd, op) {
                Step::Done(c) => {
                    self.tokens.remove(&c.token);
                    self.ready.push(c);
                }
                Step::Again { op, ready } => {
                    let st = &mut self.fds[fd as usize];
                    st.write = Some(op);
                    st.writable = ready;
                }
            }
        }
    }
}

impl std::fmt::Debug for Driver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Driver").field("pending", &self.tokens.len()).finish()
    }
}

fn read_token(op: &ReadOp) -> Token {
    match op {
        ReadOp::Accept(t) | ReadOp::Recv(t, _) => *t,
    }
}

fn write_token(op: &WriteOp) -> Token {
    match op {
        WriteOp::Send(t, _) | WriteOp::Connect(t, _) => *t,
    }
}

enum Step<O> {
    Done(Completion),
    /// Not finished; `ready` is the new readiness belief for that direction.
    Again { op: O, ready: bool },
}

fn would_block(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::WouldBlock
}

fn do_read(fd: RawFd, op: ReadOp) -> Step<ReadOp> {
    match op {
        ReadOp::Accept(token) => {
            let mut taken = Vec::new();
            while taken.len() < ACCEPT_BATCH {
                match accept_one(fd) {
                    Ok(Some(r)) => taken.push(r),
                    Ok(None) => {} // connection died before we could set it up
                    Err(e) if is_transient_accept(&e) => {}
                    // An error comes back with the next accept, if it stays.
                    Err(_) if !taken.is_empty() => break,
                    Err(e) if would_block(&e) => return Step::Again { op: ReadOp::Accept(token), ready: false },
                    Err(e) => return Step::Done(Completion { token, op: Op::Accept(Err(e)) }),
                }
            }
            Step::Done(Completion { token, op: Op::Accept(Ok(taken)) })
        }
        ReadOp::Recv(token, mut buf) => {
            let spare = buf.spare_mut();
            if spare.is_empty() {
                let e = io::Error::new(io::ErrorKind::InvalidInput, "recv into a full buffer");
                return Step::Done(Completion { token, op: Op::Recv(Err(e), buf) });
            }
            // Readiness stays set after a short read on purpose: clearing it would save one
            // EAGAIN syscall, but if the FIN arrived together with the data its edge is
            // already consumed and the next recv would wait forever. Revisit with RDHUP
            // tracking when we optimize (tokio has the same trade-off).
            loop {
                let spare = buf.spare_mut();
                // SAFETY: `spare` is a valid writable region of `spare.len()` bytes.
                let r = cvt_size(unsafe { libc::recv(fd, spare.as_mut_ptr().cast(), spare.len(), 0) });
                match r {
                    Ok(n) => {
                        buf.commit(n);
                        return Step::Done(Completion { token, op: Op::Recv(Ok(n), buf) });
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) if would_block(&e) => return Step::Again { op: ReadOp::Recv(token, buf), ready: false },
                    Err(e) => return Step::Done(Completion { token, op: Op::Recv(Err(e), buf) }),
                }
            }
        }
    }
}

fn do_write(fd: RawFd, op: WriteOp) -> Step<WriteOp> {
    match op {
        WriteOp::Send(token, buf) => {
            let data = buf.as_slice();
            if data.is_empty() {
                return Step::Done(Completion { token, op: Op::Send(Ok(0), buf) });
            }
            loop {
                let data = buf.as_slice();
                // SAFETY: `data` is a valid readable region of `data.len()` bytes.
                let r = cvt_size(unsafe { libc::send(fd, data.as_ptr().cast(), data.len(), SEND_FLAGS) });
                match r {
                    Ok(n) => return Step::Done(Completion { token, op: Op::Send(Ok(n), buf) }),
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) if would_block(&e) => return Step::Again { op: WriteOp::Send(token, buf), ready: false },
                    Err(e) => return Step::Done(Completion { token, op: Op::Send(Err(e), buf) }),
                }
            }
        }
        WriteOp::Connect(token, ConnectState::Start(addr)) => {
            let (storage, len) = sys::sockaddr_from(&addr);
            // SAFETY: `storage` holds a valid sockaddr of `len` bytes.
            let r = cvt(unsafe { libc::connect(fd, &storage as *const _ as *const libc::sockaddr, len) });
            match r {
                Ok(_) => Step::Done(Completion { token, op: Op::Connect(Ok(())) }),
                Err(e)
                    if e.raw_os_error() == Some(libc::EINPROGRESS)
                        || e.kind() == io::ErrorKind::Interrupted =>
                {
                    // Wait for the writability edge, then read SO_ERROR.
                    Step::Again { op: WriteOp::Connect(token, ConnectState::InProgress), ready: false }
                }
                Err(e) => Step::Done(Completion { token, op: Op::Connect(Err(e)) }),
            }
        }
        WriteOp::Connect(token, ConnectState::InProgress) => {
            let r = match sys::getsockopt_int(fd, libc::SOL_SOCKET, libc::SO_ERROR) {
                Ok(0) => Ok(()),
                Ok(errno) => Err(io::Error::from_raw_os_error(errno)),
                Err(e) => Err(e),
            };
            Step::Done(Completion { token, op: Op::Connect(r) })
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
const SEND_FLAGS: libc::c_int = libc::MSG_NOSIGNAL;
// macOS has no MSG_NOSIGNAL; sockets carry SO_NOSIGPIPE instead.
#[cfg(target_os = "macos")]
const SEND_FLAGS: libc::c_int = 0;

/// Errors that concern one dying connection, not the listener.
fn is_transient_accept(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::ECONNABORTED) | Some(libc::EINTR) | Some(libc::EPROTO)
    )
}

/// `Ok(None)`: a connection was accepted but could not be configured (usually already
/// reset by the peer); it has been closed and the caller should try again.
fn accept_one(fd: RawFd) -> io::Result<Option<(Sock, SocketAddr)>> {
    let mut storage = sys::zeroed_storage();
    let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    let addr_ptr = &mut storage as *mut _ as *mut libc::sockaddr;

    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    // SAFETY: `storage`/`len` are valid for writes of the advertised size.
    let nfd = cvt(unsafe { libc::accept4(fd, addr_ptr, &mut len, libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC) })?;
    #[cfg(target_os = "macos")]
    // SAFETY: `storage`/`len` are valid for writes of the advertised size.
    let nfd = cvt(unsafe { libc::accept(fd, addr_ptr, &mut len) })?;

    // SAFETY: `nfd` was just returned by accept and is owned by nobody else.
    let s = unsafe { Sock::from_raw(nfd) };
    #[cfg(target_os = "macos")]
    if sys::set_nonblock_cloexec(nfd).is_err() {
        return Ok(None);
    }
    if sock::prepare_stream(nfd).is_err() {
        return Ok(None);
    }
    match sys::sockaddr_to(&storage) {
        Ok(peer) => Ok(Some((s, peer))),
        Err(_) => Ok(None),
    }
}
