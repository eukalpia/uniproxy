//! Completion-model driver on top of a readiness poller (kqueue / epoll).
//!
//! The caller submits operations with a [`Token`] and gets [`Completion`]s back from
//! [`Driver::poll`]. Readiness backends emulate completion semantics:
//!
//! - every socket is registered once, edge-triggered, for both directions;
//! - each fd slot remembers whether it is believed readable / writable and holds at most
//!   one pending read-side op (accept / recv) and one write-side op (send / connect);
//! - nothing is read outside `poll()`. So a [`Driver::cancel`] that happens before the next
//!   `poll()` is lossless: no bytes were read on behalf of an operation nobody will see;
//! - what can be sent is sent at once ([`Driver::send_now`]): an answer does not wait until
//!   everything else that arrived has been read;
//! - a stream that gave less than there was room for is empty: it is read again after the next
//!   event, without a system call only to learn that there is nothing.
//!
//! Stale events after fd reuse are filtered by a per-slot generation number carried in
//! the event key (the same trick HAProxy uses in its pollers).

use std::io::{self, IoSlice};
use std::net::SocketAddr;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, RawFd};
use std::rc::Rc;
use std::task::Waker;
use std::time::{Duration, Instant};

use uniproxy_addr::Addr;
use uniproxy_buf::Buf;

use crate::flow::{Flow, Over, Passing, Stage};
use crate::parting::{self, Parting};
use crate::path::{self, PathState};
use crate::sock::{self, Sock};
use crate::send::{send, send_parts};
use crate::sys::{self, cvt, uninterrupted, would_block};
use crate::unix;

#[cfg(any(target_os = "macos", target_os = "freebsd"))]
use crate::kqueue::Poller;
#[cfg(target_os = "linux")]
use crate::epoll::Poller;

#[cfg(any(target_os = "macos", target_os = "freebsd"))]
pub use crate::kqueue::Notifier;
#[cfg(target_os = "linux")]
pub use crate::epoll::Notifier;

mod refused;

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

/// Datagrams taken from a socket in one go, for the same reason.
pub const DATAGRAM_BATCH: usize = 64;

/// How long a datagram is, and who sent it: `None` if the sender has no IP address.
pub type Datagram = (usize, Option<SocketAddr>);

/// A connection, and the address of the client: `None` if it came through a unix socket.
pub type Accepted = (Sock, Option<SocketAddr>);

/// Result of an operation. Buffers always come back to the caller.
#[derive(Debug)]
pub enum Op {
    /// At least one connection, at most [`ACCEPT_BATCH`].
    Accept(io::Result<Vec<Accepted>>),
    /// Bytes appended to the buffer's data (`commit` already done). `Ok(0)` is EOF.
    Recv(io::Result<usize>, Buf),
    /// Datagrams appended to the buffer's data, one after another: at least one, at most
    /// [`DATAGRAM_BATCH`].
    Datagrams(io::Result<Vec<Datagram>>, Buf),
    /// Bytes written from `buf.as_slice()`. The driver does not `advance` the buffer.
    Send(io::Result<usize>, Buf),
    Connect(io::Result<()>),
    /// See [`Driver::readable`] and [`Driver::writable`].
    Ready,
    /// See [`Driver::leaves`].
    Left,
    /// No operation: who waits for a [`Flow`] is to be woken. (The token means nothing.)
    Wake(Waker),
}

/// Readiness reported by a poller for one registered fd.
pub(crate) struct Event {
    pub key: u64,
    pub readable: bool,
    pub writable: bool,
    /// The end of the stream, an error or urgent data is there: a short read does not mean that
    /// there is nothing more, and no other event will tell.
    pub more: bool,
    /// The peer sends nothing any more: it has ended its side, or the connection is broken. There
    /// may still be something to read.
    pub left: bool,
    /// The number of the error with which the system has refused to watch the socket, or 0.
    pub refused: i32,
}

/// Event key reserved for the cross-thread notifier.
pub(crate) const NOTIFY_KEY: u64 = u64::MAX;

fn key(fd: RawFd, gen_: u32) -> u64 {
    (u64::from(gen_) << 32) | u64::from(fd as u32)
}

/// Names a socket of one driver without owning it. Once the socket is deregistered it names
/// nothing, also when the system gives the number of its descriptor to another one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SockKey {
    fd: RawFd,
    gen_: u32,
}

enum ReadOp {
    Accept(Token),
    Recv { token: Token, buf: Buf, stream: bool },
    Datagrams { token: Token, buf: Buf, longest: usize },
    Ready(Token),
    Flow { to: SockKey, flow: Rc<Flow> },
}

enum WriteOp {
    Ready(Token),
    Send(Token, Buf),
    /// Under way: over when the socket becomes writable.
    Connect(Token),
    Flow(Passing),
    /// Nobody waits for it, but the next operation does.
    Posted(Buf, Option<Box<WriteOp>>),
}

#[derive(Default)]
struct FdState {
    gen_: u32,
    registered: bool,
    readable: bool,
    writable: bool,
    /// See [`Event::more`].
    more: bool,
    dirty: bool,
    /// By [`Driver::end`]: nothing more is received.
    ended: bool,
    /// See [`Event::left`],
    left: bool,
    /// and who wants to know.
    leaving: Option<Token>,
    /// See [`Event::refused`]: for the next one who asks.
    refused: i32,
    read: Option<ReadOp>,
    write: Option<WriteOp>,
}

impl FdState {
    /// Whether an operation is under way that somebody waits for.
    fn writes(&self) -> bool {
        match &self.write {
            Some(WriteOp::Posted(_, next)) => next.is_some(),
            op => op.is_some(),
        }
    }

    /// `op` runs once the socket takes something and all that was posted is gone.
    fn waits_to_write(&mut self, op: WriteOp) {
        match &mut self.write {
            Some(WriteOp::Posted(_, next)) => *next = Some(Box::new(op)),
            write => *write = Some(op),
        }
    }
}

/// One per thread. Not `Send`: the fds it tracks belong to its thread.
pub struct Driver {
    poller: Poller,
    fds: Vec<FdState>,
    /// Sockets with an operation that may run without waiting for an event.
    dirty: Vec<RawFd>,
    events: Vec<Event>,
    ready: Vec<Completion>,
    /// What has come of flows in this turn. It goes on when everything has been read.
    passing: Vec<Passing>,
    /// The time, once somebody has asked in this turn.
    clock: Option<Instant>,
    _not_send: std::marker::PhantomData<*const ()>,
}

impl Driver {
    pub fn new() -> io::Result<Driver> {
        Ok(Driver {
            poller: Poller::new()?,
            fds: Vec::new(),
            dirty: Vec::new(),
            events: Vec::new(),
            ready: Vec::new(),
            passing: Vec::new(),
            clock: None,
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
        self.submit_read(listener.as_raw_fd(), ReadOp::Accept(token));
    }

    /// Receives from a stream into `buf.spare_mut()`.
    pub fn recv(&mut self, s: &Sock, buf: Buf, token: Token) {
        self.submit_recv(s, buf, token, true);
    }

    /// Receives one datagram into `buf.spare_mut()`.
    pub fn recv_datagram(&mut self, s: &Sock, buf: Buf, token: Token) {
        self.submit_recv(s, buf, token, false);
    }

    /// A buffer without room is a mistake that is told at once: it would otherwise wait for bytes
    /// that it cannot take.
    fn submit_recv(&mut self, s: &Sock, mut buf: Buf, token: Token, stream: bool) {
        if buf.spare_mut().is_empty() {
            let e = io::Error::new(io::ErrorKind::InvalidInput, "recv into a full buffer");
            return self.ready.push(Completion { token, op: Op::Recv(Err(e), buf) });
        }
        self.submit_read(s.as_raw_fd(), ReadOp::Recv { token, buf, stream });
    }

    /// Receives the datagrams that wait at `s`, or the next one, into `buf.spare_mut()`, as long
    /// as `longest` bytes are free there. What a datagram has beyond `longest` bytes is lost.
    pub fn recv_datagrams(&mut self, s: &Sock, mut buf: Buf, longest: usize, token: Token) {
        if longest == 0 || buf.spare_mut().len() < longest {
            let e = io::Error::new(io::ErrorKind::InvalidInput, "no room for a datagram");
            return self.ready.push(Completion { token, op: Op::Datagrams(Err(e), buf) });
        }
        self.submit_read(s.as_raw_fd(), ReadOp::Datagrams { token, buf, longest });
    }

    /// Sends `buf.as_slice()`; may write only part of it.
    pub fn send(&mut self, s: &Sock, buf: Buf, token: Token) {
        self.submit_write(s.as_raw_fd(), WriteOp::Send(token, buf));
    }

    /// Sends `data`, or a part of it, at once. `None`: the socket does not take anything now;
    /// [`Driver::send`] waits until it does.
    pub fn send_now(&mut self, s: &Sock, data: &[u8]) -> Option<io::Result<usize>> {
        self.send_parts_now(s, &[IoSlice::new(data)])
    }

    /// Like [`Driver::send_now`], for data that lies in several places.
    pub fn send_parts_now(&mut self, s: &Sock, parts: &[IoSlice<'_>]) -> Option<io::Result<usize>> {
        let fd = s.as_raw_fd();
        let st = match self.registered(fd) {
            Ok(st) => st,
            Err(e) => return Some(Err(e)),
        };
        debug_assert!(!st.writes(), "second write-side op on fd {fd}");
        if !st.writable || st.write.is_some() {
            return None;
        }
        let (r, writable) = send_parts(fd, parts);
        st.writable = writable;
        r.transpose()
    }

    /// Reads from `s` with a system call of the caller, at once. `None`: nothing is there;
    /// [`Driver::readable`] waits until something may be.
    pub fn read_now<R>(&mut self, s: &Sock, read: impl FnOnce(BorrowedFd<'_>) -> io::Result<R>) -> Option<io::Result<R>> {
        let st = match self.registered(s.as_raw_fd()) {
            Ok(st) => st,
            Err(e) => return Some(Err(e)),
        };
        debug_assert!(st.read.is_none(), "second read-side op on {s:?}");
        attempt(&mut st.readable, s, read)
    }

    /// Who has read from `s` with [`Driver::read_now`] has left nothing: it is read again after the next
    /// event, without a system call only to learn that there is nothing.
    pub fn is_drained(&mut self, s: &Sock) {
        if let Ok(st) = self.registered(s.as_raw_fd()) {
            st.readable = st.more;
        }
    }

    /// Receives from a stream into `buf.spare_mut()` at once. `None`: nothing is there;
    /// [`Driver::readable`] waits until something may be.
    pub fn recv_now(&mut self, s: &Sock, buf: Buf) -> (Option<io::Result<usize>>, Buf) {
        let fd = s.as_raw_fd();
        let st = match self.registered(fd) {
            Ok(st) => st,
            Err(e) => return (Some(Err(e)), buf),
        };
        debug_assert!(st.read.is_none(), "second read-side op on fd {fd}");
        if st.ended {
            return (Some(Err(ended())), buf);
        }
        if !st.readable {
            return (None, buf);
        }
        let (got, buf, ready) = receive(fd, buf, true);
        st.readable = ready || (got.is_some() && st.more);
        (got, buf)
    }

    /// Whether something may have come on `s` since it was read to its end, as far as the events tell
    /// that have been seen. This asks nobody.
    pub fn may_read(&mut self, s: &Sock) -> bool {
        self.registered(s.as_raw_fd()).map_or(true, |st| st.readable)
    }

    /// Writes to `s` with a system call of the caller, at once. `None`: the socket does not take
    /// anything now; [`Driver::writable`] waits until it may.
    pub fn write_now<R>(&mut self, s: &Sock, write: impl FnOnce(BorrowedFd<'_>) -> io::Result<R>) -> Option<io::Result<R>> {
        let st = match self.registered(s.as_raw_fd()) {
            Ok(st) => st,
            Err(e) => return Some(Err(e)),
        };
        debug_assert!(!st.writes(), "second write-side op on {s:?}");
        if st.write.is_some() { None } else { attempt(&mut st.writable, s, write) }
    }

    /// Takes `buf` over, and sends it with the next `poll`. Nobody is told how that went: who receives on `s`
    /// hears of a connection that has broken. What is sent after that waits for it. `Err`: this is not the
    /// time for it, as something waits to be sent already or the peer has left.
    pub fn post(&mut self, s: &Sock, buf: Buf) -> Result<(), Buf> {
        if !self.may_post(s) {
            return Err(buf);
        }
        let fd = s.as_raw_fd();
        self.fds[fd as usize].write = Some(WriteOp::Posted(buf, None));
        self.run_soon(fd);
        Ok(())
    }

    /// Whether [`Driver::post`] takes something now.
    pub fn may_post(&mut self, s: &Sock) -> bool {
        self.registered(s.as_raw_fd()).is_ok_and(|st| st.write.is_none() && st.writable && !st.left && !st.ended)
    }

    /// Whether something [posted](Self::post) to `s` is still to be sent.
    pub fn has_posted(&self, s: &Sock) -> bool {
        self.fds.get(s.as_raw_fd() as usize).is_some_and(|st| matches!(st.write, Some(WriteOp::Posted(..))))
    }

    /// Waits until there may be something to read with [`Driver::read_now`].
    pub fn readable(&mut self, s: &Sock, token: Token) {
        self.submit_read(s.as_raw_fd(), ReadOp::Ready(token));
    }

    /// Waits until [`Driver::write_now`] may succeed.
    pub fn writable(&mut self, s: &Sock, token: Token) {
        self.submit_write(s.as_raw_fd(), WriteOp::Ready(token));
    }

    /// Connects `s` (from [`sock::stream_for`]) to `addr`.
    pub fn connect(&mut self, s: &Sock, addr: Addr, token: Token) {
        let addr = match addr {
            Addr::Ip(a) => a,
            Addr::Unix(a) => return self.ready.push(Completion { token, op: Op::Connect(unix::connect(s, a)) }),
        };
        let fd = s.as_raw_fd();
        if let Err(e) = self.registered(fd) {
            return self.ready.push(Completion { token, op: Op::Connect(Err(e)) });
        }
        let (storage, len) = sys::inet_from(&addr);
        // SAFETY: `storage` holds a valid sockaddr of `len` bytes.
        let r = cvt(unsafe { libc::connect(fd, &storage as *const _ as *const libc::sockaddr, len) });
        match r {
            Err(e) if e.raw_os_error() == Some(libc::EINPROGRESS) || e.kind() == io::ErrorKind::Interrupted => {
                self.fds[fd as usize].writable = false;
                self.submit_write(fd, WriteOp::Connect(token));
            }
            r => self.ready.push(Completion { token, op: Op::Connect(r.map(drop)) }),
        }
    }

    /// Passes on what comes on `from` to `to`, until `flow` is over. Nothing else is received on `from` nor
    /// sent to `to` meanwhile.
    pub fn serve(&mut self, from: &Sock, to: &Sock, flow: Rc<Flow>) {
        let to = self.key_of(to);
        flow.set_stage(Stage::Source);
        self.submit_read(from.as_raw_fd(), ReadOp::Flow { to, flow });
    }

    /// No longer serves `flow`. What it had received and not sent is lost.
    pub fn leave(&mut self, from: &Sock, to: &Sock, flow: &Rc<Flow>) {
        if let Some(st) = self.fds.get_mut(from.as_raw_fd() as usize)
            && matches!(&st.read, Some(ReadOp::Flow { flow: of, .. }) if Rc::ptr_eq(of, flow))
        {
            st.read = None;
        }
        if let Some(st) = self.fds.get_mut(to.as_raw_fd() as usize)
        {
            let is_its = |op: &WriteOp| matches!(op, WriteOp::Flow(p) if Rc::ptr_eq(&p.flow, flow));
            match &mut st.write {
                Some(WriteOp::Posted(_, next)) => *next = next.take().filter(|op| !is_its(op)),
                Some(op) if is_its(op) => st.write = None,
                _ => {}
            }
        }
    }

    /// Drops the pending operation `token` of `s`, if any. Its buffer is freed and no
    /// completion is produced. Unknown or finished tokens are ignored.
    pub fn cancel(&mut self, s: &Sock, token: Token) {
        let Some(st) = self.fds.get_mut(s.as_raw_fd() as usize) else { return };
        if st.read.as_ref().is_some_and(|op| read_token(op) == Some(token)) {
            st.read = None;
        }
        match &mut st.write {
            Some(WriteOp::Posted(_, next)) => *next = next.take().filter(|op| write_token(op) != Some(token)),
            Some(op) if write_token(op) == Some(token) => st.write = None,
            _ => {}
        }
    }

    /// The name of `s` for [`Driver::end`].
    pub fn key_of(&mut self, s: &Sock) -> SockKey {
        let fd = s.as_raw_fd();
        // (One that the system does not watch has no name yet: see `slot`.)
        let _ = self.registered(fd);
        SockKey { fd, gen_: self.fds[fd as usize].gen_ }
    }

    /// Breaks off the connection of the socket that `key` names: what is being received, and all
    /// that would be, fails with `ConnectionAborted`. (The end of the stream would look as if the
    /// peer had said all it had to say.) False if there is no such socket any more.
    pub fn part(&mut self, key: SockKey, how: Parting) -> bool {
        let Some(st) = self.slot(key) else { return false };
        st.ended = true;
        if st.read.is_some() {
            st.readable = true;
            self.run_soon(key.fd);
        }
        parting::part(key.fd, how);
        true
    }

    /// Marks the packets of the connection for the firewall and for routing.
    pub fn mark(&mut self, key: SockKey, mark: u32) -> io::Result<()> {
        self.slot(key).map_or(Ok(()), |_| parting::set_mark(key.fd, mark))
    }

    /// The type of service of the packets of the connection.
    pub fn tos(&mut self, key: SockKey, tos: u8) -> io::Result<()> {
        self.slot(key).map_or(Ok(()), |_| parting::set_tos(key.fd, tos))
    }

    /// The state of the way to the peer of the socket that `key` names. Nothing is known of one that
    /// is closed.
    pub fn path(&mut self, key: SockKey) -> PathState {
        self.slot(key).and_then(|_| path::state_of(key.fd)).unwrap_or_default()
    }

    /// The headers of the first packet that came to the socket that `key` names, if the listener
    /// saves them. They are given once.
    pub fn saved_syn(&mut self, key: SockKey) -> Option<Vec<u8>> {
        self.slot(key).and_then(|_| path::saved_syn_of(key.fd))
    }

    /// Tells when the peer of the connected socket that `key` names has ended its side, or the
    /// connection is broken, also while there is something to read before that. It costs nothing:
    /// the system tells with its events. (HAProxy sees it when it reads on.) One at a time.
    pub fn leaves(&mut self, key: SockKey, token: Token) {
        match self.slot(key) {
            Some(st) if !st.left => {
                debug_assert!(st.leaving.is_none(), "second watch on {key:?}");
                st.leaving = Some(token);
            }
            _ => self.ready.push(Completion { token, op: Op::Left }),
        }
    }

    /// Nobody wants to know any more what [`Driver::leaves`] would tell with `token`.
    pub fn never_mind(&mut self, key: SockKey, token: Token) {
        if let Some(st) = self.slot(key).filter(|st| st.leaving == Some(token)) {
            st.leaving = None;
        }
    }

    /// Whether the peer has ended its side, as far as the events have told: a new socket has had
    /// none.
    pub fn has_left(&self, s: &Sock) -> bool {
        self.fds.get(s.as_raw_fd() as usize).is_some_and(|st| st.left)
    }

    /// Forgets `s`: pending operations are dropped without completions and late events
    /// for this fd number are ignored. Call before closing the socket.
    pub fn deregister(&mut self, s: &Sock) {
        let fd = s.as_raw_fd();
        let Some(st) = self.fds.get_mut(fd as usize) else { return };
        st.read = None;
        st.write = None;
        if st.registered {
            // Errors here only mean the kernel already forgot the fd.
            let _ = self.poller.deregister(fd);
        }
        st.gen_ = st.gen_.wrapping_add(1);
        st.registered = false;
        st.readable = false;
        st.writable = false;
        st.more = false;
        st.ended = false;
        st.left = false;
        st.leaving = None;
        st.refused = 0;
    }

    /// Runs ready operations, waits up to `timeout` (`None` = forever) for events, and
    /// appends finished operations to `out`. Returns early on a notifier wake-up.
    pub fn poll(&mut self, timeout: Option<Duration>, out: &mut Vec<Completion>) -> io::Result<()> {
        self.clock = None;
        // Those that are there now: what runs may make others run soon, or itself once more.
        let ran = self.dirty.len();
        for i in 0..ran {
            let fd = self.dirty[i];
            self.fds[fd as usize].dirty = false;
            self.run_ops(fd);
        }
        self.dirty.drain(..ran);
        self.pass_on();

        let timeout = if self.ready.is_empty() && self.dirty.is_empty() { timeout } else { Some(Duration::ZERO) };
        self.events.clear();
        self.poller.wait(&mut self.events, timeout)?;
        self.clock = None;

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
            if ev.refused != 0 {
                self.is_refused(fd, ev.refused);
                continue;
            }
            st.readable |= ev.readable;
            st.writable |= ev.writable;
            st.more |= ev.more;
            if ev.left {
                st.left = true;
                if let Some(token) = st.leaving.take() {
                    self.ready.push(Completion { token, op: Op::Left });
                }
            }
            self.run_ops(fd);
        }
        self.events = events;
        self.pass_on();

        out.append(&mut self.ready);
        Ok(())
    }

    /// The slot of the socket that `key` names, if it is still registered.
    fn slot(&mut self, key: SockKey) -> Option<&mut FdState> {
        self.fds.get_mut(key.fd as usize).filter(|st| st.registered && st.gen_ == key.gen_)
    }

    /// The slot of `fd`, which the poller knows from now on. An error: it does not (the system has no room to
    /// watch another one), and nothing may wait for this socket, for nobody would tell. The next operation
    /// asks again.
    fn registered(&mut self, fd: RawFd) -> io::Result<&mut FdState> {
        let i = fd as usize;
        if !self.fds.get(i).is_some_and(|st| st.registered) {
            self.register(fd)?;
        }
        Ok(&mut self.fds[i])
    }

    fn submit_read(&mut self, fd: RawFd, op: ReadOp) {
        let st = match self.registered(fd) {
            Ok(st) => st,
            Err(e) => return self.refuse_read(op, e),
        };
        debug_assert!(st.read.is_none(), "second read-side op on fd {fd}");
        st.read = Some(op);
        if st.readable {
            self.run_soon(fd);
        }
    }

    fn submit_write(&mut self, fd: RawFd, op: WriteOp) {
        let st = match self.registered(fd) {
            Ok(st) => st,
            Err(e) => return self.refuse_write(op, e),
        };
        debug_assert!(!st.writes(), "second write-side op on fd {fd}");
        st.waits_to_write(op);
        if st.writable {
            self.run_soon(fd);
        }
    }

    /// The operations of `fd` run with the next `poll`, before it waits.
    fn run_soon(&mut self, fd: RawFd) {
        if !std::mem::replace(&mut self.fds[fd as usize].dirty, true) {
            self.dirty.push(fd);
        }
    }

    fn run_ops(&mut self, fd: RawFd) {
        let st = &mut self.fds[fd as usize];
        if st.readable
            && let Some(op) = st.read.take()
        {
            let step = match op {
                ReadOp::Flow { to, flow } => {
                    let from = SockKey { fd, gen_: st.gen_ };
                    self.take_in(from, to, flow);
                    return self.run_write(fd);
                }
                ReadOp::Recv { token, buf, .. } if st.ended => Step::Done(Completion { token, op: Op::Recv(Err(ended()), buf) }, true),
                op => do_read(fd, op),
            };
            match step {
                Step::Done(done, ready) => {
                    st.readable = ready || st.more;
                    self.ready.push(done);
                }
                Step::Again(op) => {
                    st.readable = false;
                    st.read = Some(op);
                }
            }
        }
        self.run_write(fd);
    }

    fn run_write(&mut self, fd: RawFd) {
        let st = &mut self.fds[fd as usize];
        if st.writable
            && let Some(op) = st.write.take()
        {
            let step = match op {
                WriteOp::Flow(p) => return self.give_out(p),
                WriteOp::Posted(buf, next) => return self.deliver(fd, buf, next),
                op => do_write(fd, op),
            };
            match step {
                Step::Done(done, ready) => {
                    st.writable = ready;
                    self.ready.push(done);
                }
                Step::Again(op) => {
                    st.writable = false;
                    st.write = Some(op);
                }
            }
        }
    }
}

/// What is done without a task.
impl Driver {
    /// Sends what was [posted](Self::post), and runs what has waited for that.
    fn deliver(&mut self, fd: RawFd, mut buf: Buf, next: Option<Box<WriteOp>>) {
        let st = &mut self.fds[fd as usize];
        let (sent, writable) = send(fd, buf.as_slice());
        st.writable = writable;
        if let Ok(n) = sent {
            buf.advance(n.unwrap_or(0));
            if !buf.is_empty() {
                st.write = Some(WriteOp::Posted(buf, next));
                return;
            }
        }
        // (A connection that has broken tells so to the next operation as well.)
        st.write = next.map(|op| *op);
        if st.write.is_some() {
            st.writable |= sent.is_err();
            self.run_write(fd);
        }
    }

    fn now(&mut self) -> Instant {
        *self.clock.get_or_insert_with(Instant::now)
    }

    fn wake(&mut self, who: Option<Waker>) {
        self.ready.extend(who.map(|w| Completion { token: 0, op: Op::Wake(w) }));
    }

    /// Receives for `flow`.
    fn take_in(&mut self, from: SockKey, to: SockKey, flow: Rc<Flow>) {
        let st = &mut self.fds[from.fd as usize];
        if st.ended {
            return self.wake(flow.ends(Over::SourceLost));
        }
        let (got, mut buf, ready) = receive(from.fd, flow.buf(), true);
        st.readable = ready || (got.is_some() && st.more);
        match got {
            None => st.read = Some(ReadOp::Flow { to, flow }),
            Some(Ok(0)) => self.wake(flow.ends(Over::End)),
            Some(Err(_)) => self.wake(flow.ends(Over::SourceLost)),
            Some(Ok(n)) => {
                flow.came(n);
                flow.moves(self.now());
                self.wake(flow.told());
                let much = flow.overflows(n, buf.spare_mut().is_empty());
                self.passing.push(Passing { from, to, flow, buf, much });
            }
        }
    }

    /// Sends what has come of all flows.
    fn pass_on(&mut self) {
        let mut passing = std::mem::take(&mut self.passing);
        for p in passing.drain(..) {
            self.give_out(p);
        }
        self.passing = passing;
    }

    /// Sends what has come of a flow, and receives again when all of it is gone.
    fn give_out(&mut self, mut p: Passing) {
        let now = self.now();
        let Some(st) = self.slot(p.to) else { return self.wake(p.flow.ends(Over::SinkLost)) };
        if st.writable && st.write.is_none() {
            let (sent, writable) = send(p.to.fd, p.buf.as_slice());
            st.writable = writable;
            match sent {
                Ok(None) => {}
                Ok(Some(n)) => {
                    p.buf.advance(n);
                    p.flow.moves(now);
                }
                Err(_) => return self.wake(p.flow.ends(Over::SinkLost)),
            }
        }
        if !p.buf.is_empty() {
            // Who is slow to take it must not keep a large buffer.
            if p.buf.capacity() > 2 * p.buf.len() {
                p.buf = Buf::from_vec(p.buf.as_slice().to_vec());
            }
            debug_assert!(!st.writes(), "second write-side op on fd {}", p.to.fd);
            p.flow.set_stage(Stage::Sink);
            st.waits_to_write(WriteOp::Flow(p));
        } else if p.much {
            self.wake(p.flow.ends(Over::Much));
        } else if self.slot(p.from).is_none() {
            self.wake(p.flow.ends(Over::SourceLost));
        } else {
            p.flow.set_stage(Stage::Source);
            self.submit_read(p.from.fd, ReadOp::Flow { to: p.to, flow: p.flow });
        }
    }
}

impl std::fmt::Debug for Driver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Driver").field("fds", &self.fds.len()).finish()
    }
}

fn read_token(op: &ReadOp) -> Option<Token> {
    match op {
        ReadOp::Accept(t) | ReadOp::Ready(t) | ReadOp::Recv { token: t, .. } | ReadOp::Datagrams { token: t, .. } => Some(*t),
        ReadOp::Flow { .. } => None,
    }
}

fn write_token(op: &WriteOp) -> Option<Token> {
    match op {
        WriteOp::Send(t, _) | WriteOp::Connect(t) | WriteOp::Ready(t) => Some(*t),
        WriteOp::Flow(_) | WriteOp::Posted(..) => None,
    }
}

/// One system call of the caller, unless `ready` says that it cannot succeed.
fn attempt<R>(ready: &mut bool, s: &Sock, call: impl FnOnce(BorrowedFd<'_>) -> io::Result<R>) -> Option<io::Result<R>> {
    if !*ready {
        return None;
    }
    match call(s.as_fd()) {
        Err(e) if would_block(&e) => {
            *ready = false;
            None
        }
        r => Some(r),
    }
}

enum Step<O> {
    /// Finished, and whether the socket is believed ready for another one.
    Done(Completion, bool),
    /// The socket is not ready.
    Again(O),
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
                    Err(e) if would_block(&e) => return Step::Again(ReadOp::Accept(token)),
                    Err(e) => return Step::Done(Completion { token, op: Op::Accept(Err(e)) }, true),
                }
            }
            Step::Done(Completion { token, op: Op::Accept(Ok(taken)) }, true)
        }
        ReadOp::Flow { .. } => unreachable!("`take_in` does it"),
        ReadOp::Ready(token) => Step::Done(Completion { token, op: Op::Ready }, true),
        ReadOp::Recv { token, buf, stream } => match receive(fd, buf, stream) {
            (Some(got), buf, ready) => Step::Done(Completion { token, op: Op::Recv(got, buf) }, ready),
            (None, buf, _) => Step::Again(ReadOp::Recv { token, buf, stream }),
        },
        ReadOp::Datagrams { token, mut buf, longest } => {
            let mut taken = Vec::new();
            let mut ready = true;
            let result = loop {
                let spare = buf.spare_mut();
                if spare.len() < longest {
                    break Ok(taken); // there was room for the first
                }
                match recv_from(fd, &mut spare[..longest]) {
                    Ok((n, from)) => {
                        buf.commit(n);
                        taken.push((n, from));
                    }
                    Err(e) if would_block(&e) => {
                        if taken.is_empty() {
                            return Step::Again(ReadOp::Datagrams { token, buf, longest });
                        }
                        ready = false;
                        break Ok(taken);
                    }
                    // An error comes back with the next receive, if it stays.
                    Err(e) => break if taken.is_empty() { Err(e) } else { Ok(taken) },
                }
                if taken.len() == DATAGRAM_BATCH {
                    break Ok(taken);
                }
            };
            Step::Done(Completion { token, op: Op::Datagrams(result, buf) }, ready)
        }
    }
}

fn ended() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, "ended here")
}

/// Receives into the room of `buf`: how much, `None` if nothing is there; and whether there may be
/// more.
fn receive(fd: RawFd, mut buf: Buf, stream: bool) -> (Option<io::Result<usize>>, Buf, bool) {
    let spare = buf.spare_mut();
    let room = spare.len();
    // SAFETY: `spare` is a valid writable region of `room` bytes.
    let r = uninterrupted(|| unsafe { libc::recv(fd, spare.as_mut_ptr().cast(), room, 0) });
    match r {
        Ok(n) => {
            buf.commit(n);
            let drained = stream && 0 < n && n < room;
            (Some(Ok(n)), buf, !drained)
        }
        Err(e) if would_block(&e) => (None, buf, false),
        Err(e) => (Some(Err(e)), buf, true),
    }
}

/// Receives one datagram, and tells who sent it.
fn recv_from(fd: RawFd, into: &mut [u8]) -> io::Result<Datagram> {
    let mut storage = sys::zeroed_storage();
    let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    // SAFETY: `into` is a valid writable region of its length; `storage` and `len` are valid for
    // writes of the advertised size.
    let n = uninterrupted(|| unsafe {
        libc::recvfrom(fd, into.as_mut_ptr().cast(), into.len(), 0, (&mut storage as *mut libc::sockaddr_storage).cast(), &mut len)
    })?;
    Ok((n, sys::sockaddr_to(&storage).ok()))
}

fn do_write(fd: RawFd, op: WriteOp) -> Step<WriteOp> {
    match op {
        WriteOp::Flow(_) => unreachable!("`give_out` does it"),
        WriteOp::Posted(..) => unreachable!("`deliver` does it"),
        WriteOp::Send(token, buf) => {
            let (r, writable) = send(fd, buf.as_slice());
            match r.transpose() {
                Some(r) => Step::Done(Completion { token, op: Op::Send(r, buf) }, writable),
                None => Step::Again(WriteOp::Send(token, buf)),
            }
        }
        WriteOp::Ready(token) => Step::Done(Completion { token, op: Op::Ready }, true),
        WriteOp::Connect(token) => {
            let r = match sys::getsockopt_int(fd, libc::SOL_SOCKET, libc::SO_ERROR) {
                Ok(0) => Ok(()),
                Ok(errno) => Err(io::Error::from_raw_os_error(errno)),
                Err(e) => Err(e),
            };
            Step::Done(Completion { token, op: Op::Connect(r) }, true)
        }
    }
}

/// Errors that concern one dying connection, not the listener.
fn is_transient_accept(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::ECONNABORTED) | Some(libc::EINTR) | Some(libc::EPROTO)
    )
}

/// `Ok(None)`: a connection was accepted but could not be configured (usually already
/// reset by the peer); it has been closed and the caller should try again.
fn accept_one(fd: RawFd) -> io::Result<Option<Accepted>> {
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
    if libc::c_int::from(storage.ss_family) == libc::AF_UNIX {
        return Ok(sock::prepare(nfd).is_ok().then_some((s, None)));
    }
    if sock::prepare_stream(nfd).is_err() {
        return Ok(None);
    }
    match sys::sockaddr_to(&storage) {
        Ok(peer) => Ok(Some((s, Some(peer)))),
        Err(_) => Ok(None),
    }
}
