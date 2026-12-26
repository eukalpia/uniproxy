//! TCP and unix sockets on top of the driver. Buffers are owned: you pass a `Buf` in and get it back.
//!
//! Dropping an operation future before it completes cancels the operation. With the
//! readiness backends no data is lost if that happens before the next loop iteration;
//! a recv whose completion was already delivered but not yet observed is lost together
//! with its buffer, so only drop a recv when abandoning the connection or on timeout.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::future::{Future, poll_fn};
use std::io::{self, IoSlice};
use std::net::SocketAddr;
use std::os::fd::{AsFd, BorrowedFd};
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll};

use uniproxy_addr::Addr;
use uniproxy_buf::Buf;
use uniproxy_io::path::PathState;
use uniproxy_io::ConnectOpts;
use uniproxy_io::file::File;
use uniproxy_io::flow::{Flow, Over, Stage};
use uniproxy_io::splice::Pipe;
use uniproxy_io::connect::{datagrams_to, made_elsewhere, socket_for, with_options};
use uniproxy_io::datagrams;
use uniproxy_io::sock::{self, ListenOpts, StreamOpts};
use uniproxy_io::{Accepted, Datagram, Op, Parting, Sock, SockKey, Token};

use crate::balance::Place;
use crate::exec::{try_with, with};

/// A socket registered with the current thread's driver; deregisters on drop.
#[derive(Debug)]
struct Registered(Option<Sock>);

impl Registered {
    fn new(s: Sock) -> Registered {
        Registered(Some(s))
    }

    fn get(&self) -> &Sock {
        self.0.as_ref().expect("socket taken")
    }

    /// Deregisters and hands the socket back (e.g. to move it to another thread).
    fn take(mut self) -> Sock {
        let s = self.0.take().expect("socket taken");
        try_with(|rt| rt.driver.borrow_mut().deregister(&s));
        s
    }
}

impl Drop for Registered {
    fn drop(&mut self) {
        if let Some(s) = &self.0 {
            try_with(|rt| rt.driver.borrow_mut().deregister(s));
        }
    }
}

enum Submit {
    Accept,
    Recv(Buf),
    RecvDatagram(Buf),
    RecvDatagrams(Buf, usize),
    Send(Buf),
    Connect(Addr),
    Readable,
    Writable,
}

/// One in-flight driver operation.
struct OpFuture<'a> {
    sock: &'a Sock,
    submit: Option<Submit>,
    token: Option<Token>,
}

impl<'a> OpFuture<'a> {
    fn new(sock: &'a Sock, submit: Submit) -> Self {
        OpFuture { sock, submit: Some(submit), token: None }
    }
}

impl Future for OpFuture<'_> {
    type Output = Op;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Op> {
        let this = &mut *self;
        with(|rt| {
            if let Some(token) = this.token {
                let Some(op) = rt.ops.borrow_mut().take(token, |who| who.renew(rt, cx.waker())) else { return Poll::Pending };
                this.token = None;
                return Poll::Ready(op);
            }
            let mut driver = rt.driver.borrow_mut();
            let submit = this.submit.take().expect("polled after completion");
            if let Submit::Send(b) = &submit
                && rt.may_go_on()
                && let Some(r) = driver.send_now(this.sock, b.as_slice())
            {
                let Submit::Send(b) = submit else { unreachable!() };
                return Poll::Ready(Op::Send(r, b));
            }
            let token = rt.ops.borrow_mut().begin(rt.who(cx.waker()));
            match submit {
                Submit::Accept => driver.accept(this.sock, token),
                Submit::Recv(b) => driver.recv(this.sock, b, token),
                Submit::RecvDatagram(b) => driver.recv_datagram(this.sock, b, token),
                Submit::RecvDatagrams(b, longest) => driver.recv_datagrams(this.sock, b, longest, token),
                Submit::Send(b) => driver.send(this.sock, b, token),
                Submit::Connect(a) => driver.connect(this.sock, a, token),
                Submit::Readable => driver.readable(this.sock, token),
                Submit::Writable => driver.writable(this.sock, token),
            }
            this.token = Some(token);
            Poll::Pending
        })
    }
}

impl Drop for OpFuture<'_> {
    fn drop(&mut self) {
        if let Some(token) = self.token.take() {
            try_with(|rt| {
                rt.driver.borrow_mut().cancel(self.sock, token);
                rt.ops.borrow_mut().give_up(token);
            });
        }
    }
}

/// See [`TcpStream::serve`].
struct Served<'a> {
    from: &'a Sock,
    to: &'a Sock,
    flow: &'a Rc<Flow>,
    began: bool,
}

impl Future for Served<'_> {
    type Output = Over;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Over> {
        if !std::mem::replace(&mut self.began, true) {
            with(|rt| rt.driver.borrow_mut().serve(self.from, self.to, self.flow.clone()));
        }
        if let Stage::Over(how) = self.flow.stage() {
            return Poll::Ready(how);
        }
        self.flow.wakes(cx.waker());
        Poll::Pending
    }
}

impl Drop for Served<'_> {
    fn drop(&mut self) {
        if self.began {
            try_with(|rt| rt.driver.borrow_mut().leave(self.from, self.to, self.flow));
        }
    }
}

/// A listening socket on the current thread.
#[derive(Debug)]
pub struct TcpListener {
    sock: Registered,
    /// Clients of a unix socket have no address of their own: this one stands for them.
    at: Option<Addr>,
    /// Applied to every accepted socket (keep-alive, linger, user timeout).
    accepted: StreamOpts,
    /// Accepted, and not handed out yet: the driver takes several at a time.
    waiting: RefCell<VecDeque<Accepted>>,
}

impl TcpListener {
    /// Binds a non-blocking listener (backlog 1024).
    pub fn bind(addr: SocketAddr) -> io::Result<TcpListener> {
        TcpListener::bind_to(addr.into())
    }

    /// Like [`TcpListener::bind`], also for a unix socket.
    pub fn bind_to(addr: Addr) -> io::Result<TcpListener> {
        // A socket inherited from the supervisor takes the place of a new bind.
        if let Some(mut s) = uniproxy_io::inherit::take(addr) {
            return Ok(TcpListener::from_sock(s.swap_remove(0)));
        }
        Ok(TcpListener::from_sock(sock::open(addr, 1, &ListenOpts::default())?.swap_remove(0)))
    }

    /// Wraps a listening socket created elsewhere (e.g. with `SO_REUSEPORT`).
    pub fn from_sock(s: Sock) -> TcpListener {
        let at = sock::bound_to(&s);
        TcpListener { sock: Registered::new(s), at, accepted: StreamOpts::default(), waiting: RefCell::default() }
    }

    /// Sets the options applied to each connection this listener accepts.
    pub fn with_accepted(mut self, opts: StreamOpts) -> TcpListener {
        self.accepted = opts;
        self
    }

    /// Next connection. With accepted options set, a connection whose options cannot be
    /// applied is closed and the next one is taken. Returns at once while accepted ones wait,
    /// so whoever polls this before giving the listener up loses none.
    ///
    /// The address is that of the client, or of the listener if that is a unix socket.
    pub async fn accept(&self) -> io::Result<(TcpStream, Addr)> {
        self.next().await.map(|(s, from)| (TcpStream::accepted(s, Place::here()), from))
    }

    /// [`TcpListener::accept`] of a socket that this thread may give away.
    pub(crate) async fn next(&self) -> io::Result<(Sock, Addr)> {
        loop {
            let next = self.waiting.borrow_mut().pop_front();
            if let Some((s, client)) = next {
                let ready = client.is_none() || sock::prepare_accepted(&s, &self.accepted).is_ok();
                if ready && let Some(from) = client.map(Addr::Ip).or(self.at) {
                    return Ok((s, from));
                }
                continue;
            }
            match OpFuture::new(self.sock.get(), Submit::Accept).await {
                Op::Accept(Ok(taken)) => self.waiting.borrow_mut().extend(taken),
                Op::Accept(Err(e)) => return Err(e),
                _ => unreachable!("accept produced another op"),
            }
        }
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        sock::local_addr(self.sock.get())
    }
}

/// A connected TCP or unix socket on the current thread.
#[derive(Debug)]
pub struct TcpStream {
    sock: Registered,
    /// Of a client: it counts for the thread.
    _place: Option<Place>,
}

impl TcpStream {
    /// A connection that was made elsewhere, and does not block.
    pub fn from_sock(s: Sock) -> TcpStream {
        TcpStream { sock: Registered::new(s), _place: None }
    }

    /// One that a listener has accepted.
    pub(crate) fn accepted(s: Sock, place: Option<Place>) -> TcpStream {
        TcpStream { sock: Registered::new(s), _place: place }
    }

    pub async fn connect(addr: impl Into<Addr>) -> io::Result<TcpStream> {
        TcpStream::connect_with(addr, &ConnectOpts::default()).await
    }

    /// Connects as `opts` say, which are for TCP only.
    pub async fn connect_with(addr: impl Into<Addr>, opts: &ConnectOpts) -> io::Result<TcpStream> {
        let addr = addr.into();
        let s = match (&opts.namespace, addr.inet()) {
            (Some(namespace), Some(to)) => {
                // The loop does not wait for the thread that is there.
                let namespace = namespace.clone();
                let made = crate::aside(move || made_elsewhere(&to, &namespace)).await;
                with_options(made.ok_or(io::ErrorKind::OutOfMemory)??, &to, opts)?
            }
            _ => socket_for(addr, opts)?,
        };
        let s = TcpStream::from_sock(s);
        match OpFuture::new(s.sock.get(), Submit::Connect(addr)).await {
            Op::Connect(r) => r.map(|()| s),
            _ => unreachable!("connect produced another op"),
        }
    }

    /// Receives into `buf`'s spare space. `Ok(0)` means EOF.
    pub async fn recv(&self, buf: Buf) -> (io::Result<usize>, Buf) {
        match OpFuture::new(self.sock.get(), Submit::Recv(buf)).await {
            Op::Recv(r, b) => (r, b),
            _ => unreachable!("recv produced another op"),
        }
    }

    /// See [`AsyncStream::recv_first`].
    pub async fn recv_first(&self, buf: fn() -> Buf) -> (io::Result<usize>, Buf) {
        loop {
            let may = with(|rt| rt.driver.borrow_mut().may_read(self.sock.get()) && rt.has_turns());
            if may && let (Some(got), buf) = with(|rt| rt.driver.borrow_mut().recv_now(self.sock.get(), buf())) {
                return (got, buf);
            }
            self.readable().await;
        }
    }

    /// Waits until there may be something to receive. No receive meanwhile.
    pub async fn readable(&self) {
        OpFuture::new(self.sock.get(), Submit::Readable).await;
    }

    /// See [`AsyncStream::may_post`].
    pub fn may_post(&self) -> bool {
        with(|rt| rt.is_batch() && rt.driver.borrow_mut().may_post(self.sock.get()))
    }

    /// See [`AsyncStream::post`].
    pub fn post(&self, buf: Buf) -> Result<(), Buf> {
        // Alone it is sent at once, which is as good.
        with(|rt| if rt.is_batch() { rt.driver.borrow_mut().post(self.sock.get(), buf) } else { Err(buf) })
    }

    /// See [`AsyncStream::has_posted`].
    pub fn has_posted(&self) -> bool {
        with(|rt| rt.driver.borrow().has_posted(self.sock.get()))
    }

    /// Sends `buf.as_slice()`, possibly partially. The buffer is returned unchanged.
    pub async fn send(&self, buf: Buf) -> (io::Result<usize>, Buf) {
        match OpFuture::new(self.sock.get(), Submit::Send(buf)).await {
            Op::Send(r, b) => (r, b),
            _ => unreachable!("send produced another op"),
        }
    }

    /// Sends `parts`, or the first part of all that, without waiting. `None`: the socket does not
    /// take anything now, or this task has done enough for one turn of the loop: see
    /// [`TcpStream::writable`]. Not while another send is under way.
    pub fn send_now(&self, parts: &[IoSlice<'_>]) -> Option<io::Result<usize>> {
        if with(|rt| rt.may_go_on()) { self.send_ready(parts) } else { None }
    }

    /// Like [`TcpStream::send_now`] for a task that has waited its turn in
    /// [`TcpStream::writable`].
    pub fn send_ready(&self, parts: &[IoSlice<'_>]) -> Option<io::Result<usize>> {
        with(|rt| rt.driver.borrow_mut().send_parts_now(self.sock.get(), parts))
    }

    /// Waits until the socket may take something, and until the others had their turn. No send
    /// meanwhile.
    pub async fn writable(&self) {
        OpFuture::new(self.sock.get(), Submit::Writable).await;
    }

    /// See [`AsyncStream::send_file`].
    pub async fn send_file(&self, head: &[u8], file: &File, at: u64, most: usize) -> io::Result<usize> {
        self.once_writable(|| with(|rt| rt.driver.borrow_mut().write_now(self.sock.get(), |to| file.send_to(to, head, at, most)))).await
    }

    /// Passes on to `to` what comes here, in the event loop: no task runs for it until `flow` is over.
    /// Nobody else receives here nor sends to `to` meanwhile. What has come and has not gone is lost when
    /// this is dropped before the end.
    pub fn serve<'a>(&'a self, to: &'a TcpStream, flow: &'a Rc<Flow>) -> impl Future<Output = Over> + 'a {
        Served { from: self.sock.get(), to: to.sock.get(), flow, began: false }
    }

    /// See [`AsyncStream::fill`].
    pub async fn fill(&self, pipe: &mut Pipe, most: usize) -> io::Result<usize> {
        let mut turn = with(|rt| rt.may_go_on());
        loop {
            if !turn {
                self.readable().await;
            }
            turn = false;
            if let Some(got) = with(|rt| rt.driver.borrow_mut().read_now(self.sock.get(), |from| pipe.fill(from, most))) {
                return got;
            }
        }
    }

    /// See [`AsyncStream::drain`].
    pub async fn drain(&self, pipe: &mut Pipe) -> io::Result<usize> {
        let mut turn = with(|rt| rt.may_go_on());
        loop {
            if !turn {
                self.writable().await;
            }
            turn = false;
            if let Some(sent) = with(|rt| rt.driver.borrow_mut().write_now(self.sock.get(), |to| pipe.drain(to))) {
                return sent;
            }
        }
    }

    /// See [`AsyncStream::send_parts`].
    pub async fn send_parts(&self, parts: [&[u8]; 2]) -> io::Result<usize> {
        self.once_writable(|| self.send_ready(&parts.map(IoSlice::new))).await
    }

    /// Repeats `send` until the socket takes something.
    async fn once_writable(&self, send: impl Fn() -> Option<io::Result<usize>>) -> io::Result<usize> {
        let mut turn = with(|rt| rt.may_go_on());
        loop {
            if !turn {
                self.writable().await;
            }
            turn = false;
            if let Some(sent) = send() {
                return sent;
            }
        }
    }

    /// Sends all of `buf.as_slice()`. On return the buffer is fully advanced on success,
    /// or advanced past what was sent before the error.
    pub async fn send_all(&self, mut buf: Buf) -> (io::Result<()>, Buf) {
        while !buf.is_empty() {
            let (r, b) = self.send(buf).await;
            buf = b;
            match r {
                Ok(0) => return (Err(io::ErrorKind::WriteZero.into()), buf),
                Ok(n) => buf.advance(n),
                Err(e) => return (Err(e), buf),
            }
        }
        (Ok(()), buf)
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        sock::local_addr(self.sock.get())
    }

    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        sock::peer_addr(self.sock.get())
    }

    /// The address of this end, if it has one: the client's end of a unix socket has none.
    pub fn bound_to(&self) -> Option<Addr> {
        sock::bound_to(self.sock.get())
    }

    /// Whether the connection is silent and open: nothing received, not closed by the peer.
    pub fn is_quiet(&self) -> bool {
        sock::is_quiet(self.sock.get())
    }

    /// [`TcpStream::is_quiet`] for those who ask often: the system is asked only when the last look at
    /// the events has shown that something may have come.
    pub fn seems_quiet(&self) -> bool {
        !with(|rt| rt.driver.borrow_mut().may_read(self.sock.get())) || self.is_quiet()
    }

    /// Half-closes: the peer sees EOF, receiving on this side keeps working.
    pub fn shutdown_write(&self) -> io::Result<()> {
        sock::shutdown_write(self.sock.get())
    }

    /// Ends the connection for both sides at once: also an operation that waits on this socket
    /// ends, as if the peer had closed it.
    pub fn shutdown_both(&self) -> io::Result<()> {
        sock::shutdown_both(self.sock.get())
    }

    /// Lets somebody else on this thread ask about the connection or end it, without keeping it
    /// open.
    pub fn handle(&self) -> Handle {
        Handle(with(|rt| rt.driver.borrow_mut().key_of(self.sock.get())))
    }

    /// What the system knows of the way to the peer. This is a system call.
    pub fn path(&self) -> PathState {
        uniproxy_io::path::state(self.sock.get())
    }

    /// Completes when the peer has ended its side or the connection is broken, also while there is
    /// something to read before that, and without reading it. One at a time. A client that waits
    /// for its answer does not end its side, so one that did has gone.
    pub fn leaving(&self) -> Leaving {
        Leaving { of: Some(with(|rt| rt.driver.borrow_mut().key_of(self.sock.get()))), token: None }
    }

    /// Whether the peer has ended its side or the connection is broken, as far as is known: it
    /// is found out while waiting for this socket.
    pub fn has_left(&self) -> bool {
        with(|rt| rt.driver.borrow().has_left(self.sock.get()))
    }

    /// Detaches the socket from this thread's driver, e.g. to hand it to another thread.
    pub fn into_sock(self) -> Sock {
        self.sock.take()
    }
}

/// See [`TcpStream::leaving`]. Of use only on the thread of the connection. It does not keep the
/// connection open, and it is over when that is closed here. Waiting costs no system call, so it
/// can go on as long as the connection.
#[derive(Debug)]
pub struct Leaving {
    /// `None`: it is not known when the peer leaves, or it has left.
    of: Option<SockKey>,
    token: Option<Token>,
}

impl Leaving {
    /// For streams that cannot tell: never completes.
    pub const NEVER: Leaving = Leaving { of: None, token: None };

    /// Does `work`; `None` if the peer leaves before it is done.
    pub async fn unless<T>(&mut self, mut work: Pin<&mut impl Future<Output = T>>) -> Option<T> {
        poll_fn(|cx| match work.as_mut().poll(cx) {
            Poll::Ready(done) => Poll::Ready(Some(done)),
            Poll::Pending => Pin::new(&mut *self).poll(cx).map(|()| None),
        })
        .await
    }
}

impl Future for Leaving {
    type Output = ();
    /// Once it has completed, it completes no more.
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let Some(key) = self.of else { return Poll::Pending };
        let left = with(|rt| {
            let mut ops = rt.ops.borrow_mut();
            match self.token {
                Some(token) => ops.take(token, |who| who.renew(rt, cx.waker())).is_some(),
                None => {
                    let token = ops.begin(rt.who(cx.waker()));
                    rt.driver.borrow_mut().leaves(key, token);
                    self.token = Some(token);
                    false
                }
            }
        });
        if left {
            *self = Leaving::NEVER;
            return Poll::Ready(());
        }
        Poll::Pending
    }
}

impl Drop for Leaving {
    fn drop(&mut self) {
        if let (Some(key), Some(token)) = (self.of, self.token) {
            try_with(|rt| {
                rt.driver.borrow_mut().never_mind(key, token);
                rt.ops.borrow_mut().give_up(token);
            });
        }
    }
}

/// See [`TcpStream::handle`]. Of use only on the thread of the connection.
#[derive(Debug, Clone, Copy)]
pub struct Handle(SockKey);

impl Handle {
    /// Ends the connection for both sides: whoever receives from it, now or later, gets an error,
    /// as if it had broken. False if it is closed already.
    pub fn end(self) -> bool {
        self.part(Parting::Close)
    }

    /// The same, and `how` says what the peer notices of it.
    pub fn part(self, how: Parting) -> bool {
        try_with(|rt| rt.driver.borrow_mut().part(self.0, how)).unwrap_or(false)
    }

    /// Marks the packets of the connection for the firewall and for routing.
    pub fn mark(self, mark: u32) -> io::Result<()> {
        try_with(|rt| rt.driver.borrow_mut().mark(self.0, mark)).unwrap_or(Ok(()))
    }

    /// The type of service of the packets of the connection.
    pub fn tos(self, tos: u8) -> io::Result<()> {
        try_with(|rt| rt.driver.borrow_mut().tos(self.0, tos)).unwrap_or(Ok(()))
    }

    /// As [`TcpStream::path`]. Nothing is known of a connection that is closed.
    pub fn path(self) -> PathState {
        try_with(|rt| rt.driver.borrow_mut().path(self.0)).unwrap_or_default()
    }

    /// The headers of the first packet of the peer, if the listener saves them
    /// ([`uniproxy_io::sock::ListenOpts::save_syn`]). The system gives them away once.
    pub fn saved_syn(self) -> Option<Vec<u8>> {
        try_with(|rt| rt.driver.borrow_mut().saved_syn(self.0)).flatten()
    }
}

/// A socket on the current thread for system calls that the caller makes: those of QUIC tell and
/// take more than the bytes.
#[derive(Debug)]
pub struct OwnCalls {
    sock: Registered,
}

impl OwnCalls {
    pub fn from_sock(s: Sock) -> OwnCalls {
        OwnCalls { sock: Registered::new(s) }
    }

    pub fn sock(&self) -> &Sock {
        self.sock.get()
    }

    /// Reads with `read`, as often as it takes until something is there. `read` is called again
    /// after it said `WouldBlock`. One reader at a time. The other tasks get their turn first,
    /// however much there is to read.
    pub async fn read<R>(&self, mut read: impl FnMut(BorrowedFd<'_>) -> io::Result<R>) -> io::Result<R> {
        loop {
            OpFuture::new(self.sock.get(), Submit::Readable).await;
            if let Some(r) = with(|rt| rt.driver.borrow_mut().read_now(self.sock.get(), &mut read)) {
                return r;
            }
        }
    }

    /// Like [`OwnCalls::read`], with a `read` that knows whether it has left something: that is the second
    /// of what it gives, and it saves the call that would find nothing.
    pub async fn read_all<R>(&self, mut read: impl FnMut(BorrowedFd<'_>) -> io::Result<(R, bool)>) -> io::Result<R> {
        let (got, drained) = self.read(&mut read).await?;
        if drained {
            with(|rt| rt.driver.borrow_mut().is_drained(self.sock.get()));
        }
        Ok(got)
    }

    /// Writes with `write` at once, or not at all: `None`, and [`OwnCalls::writable`] waits.
    pub fn write_now<R>(&self, write: impl FnOnce(BorrowedFd<'_>) -> io::Result<R>) -> Option<io::Result<R>> {
        with(|rt| rt.driver.borrow_mut().write_now(self.sock.get(), write))
    }

    /// Waits until the socket may take something. One at a time, and no [`OwnCalls::write_now`]
    /// meanwhile.
    pub async fn writable(&self) {
        OpFuture::new(self.sock.get(), Submit::Writable).await;
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        sock::local_addr(self.sock.get())
    }
}

/// A UDP socket on the current thread that takes datagrams from anybody.
#[derive(Debug)]
pub struct UdpListener {
    sock: Registered,
}

impl UdpListener {
    /// Wraps a bound socket (see `uniproxy_io::sock::udp_at`).
    pub fn from_sock(s: Sock) -> UdpListener {
        UdpListener { sock: Registered::new(s) }
    }

    /// Receives the datagrams that wait, or the next one, into `buf`'s spare space, as long as
    /// `longest` bytes are free there; what a datagram has beyond that is lost. They stand one
    /// after another, with the length and the sender of each in the answer.
    pub async fn recv(&self, buf: Buf, longest: usize) -> (io::Result<Vec<Datagram>>, Buf) {
        match OpFuture::new(self.sock.get(), Submit::RecvDatagrams(buf, longest)).await {
            Op::Datagrams(r, b) => (r, b),
            _ => unreachable!("recv produced another op"),
        }
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        sock::local_addr(self.sock.get())
    }
}

/// A UDP socket on the current thread that talks to one address.
#[derive(Debug)]
pub struct UdpSocket {
    sock: Registered,
}

impl UdpSocket {
    /// A socket with a port of its own; only datagrams from `addr` arrive on it.
    pub fn connect(addr: SocketAddr) -> io::Result<UdpSocket> {
        Ok(UdpSocket { sock: Registered::new(sock::udp_to(&addr)?) })
    }

    /// The same with those of `opts` that are not for TCP.
    pub fn connect_with(addr: SocketAddr, opts: &ConnectOpts) -> io::Result<UdpSocket> {
        Ok(UdpSocket { sock: Registered::new(datagrams_to(&addr, opts)?) })
    }

    /// Sends `buf.as_slice()` as one datagram, also if it is empty.
    pub async fn send(&self, buf: Buf) -> (io::Result<usize>, Buf) {
        if buf.is_empty() {
            // (On a stream there would be nothing to do.)
            return (datagrams::send(self.sock.get().as_fd(), None, &[], 0).map(|_| 0), buf);
        }
        match OpFuture::new(self.sock.get(), Submit::Send(buf)).await {
            Op::Send(r, b) => (r, b),
            _ => unreachable!("send produced another op"),
        }
    }

    /// Receives one datagram into `buf`'s spare space. What does not fit is lost.
    pub async fn recv(&self, buf: Buf) -> (io::Result<usize>, Buf) {
        match OpFuture::new(self.sock.get(), Submit::RecvDatagram(buf)).await {
            Op::Recv(r, b) => (r, b),
            _ => unreachable!("recv produced another op"),
        }
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        sock::local_addr(self.sock.get())
    }
}

/// A connected byte stream on the current thread: plain TCP, TLS, ... The proxy's
/// forwarding code is generic over it. Buffers are owned and returned, as with
/// [`TcpStream`]. `recv` and `send_all` may run at the same time from two futures on
/// the same thread (full duplex).
#[allow(async_fn_in_trait)]
pub trait AsyncStream {
    /// Appends received bytes to `buf`'s spare space; `Ok(0)` is a clean end of stream.
    async fn recv(&self, buf: Buf) -> (io::Result<usize>, Buf);
    /// Receives like [`recv`](Self::recv) into a buffer that `buf` makes when something is there: who
    /// waits long has none. What comes is read when it is this task's turn, not before.
    async fn recv_first(&self, buf: fn() -> Buf) -> (io::Result<usize>, Buf) {
        self.recv(buf()).await
    }
    /// Sends all of `buf.as_slice()`.
    async fn send_all(&self, buf: Buf) -> (io::Result<()>, Buf);
    /// Hands `buf` over to be sent soon, and does not say how that went: who receives here next hears of a
    /// connection that has broken. `Err`: not now, or not with this stream.
    fn post(&self, buf: Buf) -> Result<(), Buf> {
        Err(buf)
    }
    /// Whether [`post`](Self::post) takes `n` bytes now, and it is better than to send them.
    fn may_post(&self, _n: usize) -> bool {
        false
    }
    /// Whether something that was posted is still to be sent. It is lost if the stream is dropped now.
    fn has_posted(&self) -> bool {
        false
    }
    /// Waits until all that was posted is gone. No send meanwhile.
    async fn settle(&self) {}
    /// Ends the sending direction; receiving keeps working.
    async fn shutdown_write(&self) -> io::Result<()>;
    /// Sends what fits of `parts`, which follow each other and are not both empty, and says how much
    /// that was. They stay where they are, unless this stream has to work on them.
    async fn send_parts(&self, parts: [&[u8]; 2]) -> io::Result<usize> {
        let all = Buf::from_vec(parts.concat());
        let len = all.len();
        self.send_all(all).await.0.map(|()| len)
    }
    /// Sends what fits of `head` and of the `most` bytes of `file` from `at` on that follow it, at
    /// least one of them, those of the file without copying them through this process; 0 at the end
    /// of the file. `Unsupported` if this stream or the file cannot do that: nothing was sent then.
    /// What is not in memory yet holds up the thread: see [`File::is_in_memory`].
    async fn send_file(&self, _head: &[u8], _file: &File, _at: u64, _most: usize) -> io::Result<usize> {
        Err(io::ErrorKind::Unsupported.into())
    }
    /// The socket, if the bytes of this stream are those of the socket.
    fn as_tcp(&self) -> Option<&TcpStream> {
        None
    }
    /// This side has broken the connection off: that it ends does not mean that the peer had said all.
    fn is_cut(&self) -> bool {
        false
    }
    /// Whether [`fill`](Self::fill) and [`drain`](Self::drain) work with this one.
    fn takes_pipes(&self) -> bool {
        false
    }
    /// Receives up to `most` bytes into the empty `pipe`, without a copy of them. `Ok(0)` is a clean end of
    /// the stream.
    async fn fill(&self, _pipe: &mut Pipe, _most: usize) -> io::Result<usize> {
        Err(io::ErrorKind::Unsupported.into())
    }
    /// Sends what is in `pipe`, possibly partially.
    async fn drain(&self, _pipe: &mut Pipe) -> io::Result<usize> {
        Err(io::ErrorKind::Unsupported.into())
    }
    /// Completes when the peer has left: see [`TcpStream::leaving`]. Never, if this stream cannot
    /// tell.
    fn leaving(&self) -> Leaving {
        Leaving::NEVER
    }
}

impl AsyncStream for TcpStream {
    async fn recv(&self, buf: Buf) -> (io::Result<usize>, Buf) {
        TcpStream::recv(self, buf).await
    }
    async fn recv_first(&self, buf: fn() -> Buf) -> (io::Result<usize>, Buf) {
        TcpStream::recv_first(self, buf).await
    }
    async fn send_all(&self, buf: Buf) -> (io::Result<()>, Buf) {
        TcpStream::send_all(self, buf).await
    }
    fn post(&self, buf: Buf) -> Result<(), Buf> {
        TcpStream::post(self, buf)
    }
    fn may_post(&self, _n: usize) -> bool {
        TcpStream::may_post(self)
    }
    fn has_posted(&self) -> bool {
        TcpStream::has_posted(self)
    }
    async fn settle(&self) {
        if TcpStream::has_posted(self) {
            // (It waits for what was posted before.)
            self.writable().await;
        }
    }
    async fn shutdown_write(&self) -> io::Result<()> {
        TcpStream::shutdown_write(self)
    }
    async fn send_parts(&self, parts: [&[u8]; 2]) -> io::Result<usize> {
        TcpStream::send_parts(self, parts).await
    }
    async fn send_file(&self, head: &[u8], file: &File, at: u64, most: usize) -> io::Result<usize> {
        TcpStream::send_file(self, head, file, at, most).await
    }
    fn as_tcp(&self) -> Option<&TcpStream> {
        Some(self)
    }
    fn takes_pipes(&self) -> bool {
        true
    }
    async fn fill(&self, pipe: &mut Pipe, most: usize) -> io::Result<usize> {
        TcpStream::fill(self, pipe, most).await
    }
    async fn drain(&self, pipe: &mut Pipe) -> io::Result<usize> {
        TcpStream::drain(self, pipe).await
    }
    fn leaving(&self) -> Leaving {
        TcpStream::leaving(self)
    }
}
