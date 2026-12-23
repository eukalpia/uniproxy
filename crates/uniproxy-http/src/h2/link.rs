//! The loop around one HTTP/2 connection, whichever side of it we are.
//!
//! A reader feeds bytes into the sans-IO [`Connection`] and hands out its events, a flusher
//! writes `pending_output`, and the tasks that work on streams take what arrived for them from
//! their [`Inbox`]. All share the connection through a `RefCell` that is never held across an
//! `.await`.
//!
//! Memory: body bytes wait in the stream's inbox, and the peer gets its window back only as they
//! are taken. A stream that nobody empties therefore stops by itself; the reader never stops,
//! so the other streams and all control frames go on. What we send waits in the connection's
//! output, which is bounded too (`max_pending_output`), whatever windows the peer grants.

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, VecDeque};
use std::future::{Future, poll_fn};
use std::pin::pin;
use std::rc::Rc;
use std::task::{Poll, Waker};
use std::time::{Duration, Instant};

use uniproxy_buf::Buf;
use uniproxy_h2conn::{Connection, ErrorCode, Event, HeaderField};
use uniproxy_rt::{self as rt, AsyncStream};

/// A single-waiter wake-up flag.
#[derive(Default)]
pub(super) struct Notify {
    set: Cell<bool>,
    waker: RefCell<Option<Waker>>,
}

impl Notify {
    pub fn notify(&self) {
        self.set.set(true);
        if let Some(w) = self.waker.borrow_mut().take() {
            w.wake();
        }
    }

    pub async fn wait(&self) {
        poll_fn(|cx| {
            if self.set.replace(false) {
                return Poll::Ready(());
            }
            *self.waker.borrow_mut() = Some(cx.waker().clone());
            Poll::Pending
        })
        .await
    }
}

/// What has arrived of a message body and was not taken yet.
#[derive(Default)]
pub(super) struct Inbox {
    pieces: RefCell<VecDeque<Vec<u8>>>,
    /// Bytes in `pieces`.
    waiting: Cell<usize>,
    /// Bytes for which the peer has not got its window back: those in `pieces`, and those that
    /// were taken and not reported with [`Link::consumed`].
    owed: Cell<usize>,
    ended: Cell<bool>,
    trailers: RefCell<Vec<HeaderField>>,
    /// Something arrived, or nothing more will.
    pub arrived: Notify,
    /// The stream can send again, or never will.
    pub writable: Notify,
}

impl Inbox {
    /// Adds a piece of the body; `end`: it was the last one.
    fn push(&self, piece: Vec<u8>, end: bool) {
        if !piece.is_empty() {
            self.waiting.set(self.waiting.get() + piece.len());
            self.owed.set(self.owed.get() + piece.len());
            self.pieces.borrow_mut().push_back(piece);
        }
        if end {
            self.ended.set(true);
        }
        self.arrived.notify();
    }

    /// The next piece, if one is here. Report it with [`Link::consumed`] once it is out of
    /// memory.
    pub fn pop(&self) -> Option<Vec<u8>> {
        let piece = self.pieces.borrow_mut().pop_front()?;
        self.waiting.set(self.waiting.get() - piece.len());
        Some(piece)
    }

    /// The whole body has arrived.
    pub fn has_ended(&self) -> bool {
        self.ended.get()
    }

    pub fn end(&self) {
        self.ended.set(true);
    }

    pub fn waiting(&self) -> usize {
        self.waiting.get()
    }

    /// A copy of what is here; it stays.
    pub fn peek(&self) -> Vec<u8> {
        self.pieces.borrow().iter().flatten().copied().collect()
    }

    pub fn has_trailers(&self) -> bool {
        !self.trailers.borrow().is_empty()
    }

    /// The trailer fields, once the body has ended.
    pub fn take_trailers(&self) -> Vec<HeaderField> {
        self.trailers.take()
    }
}

/// Why nothing more will come on a stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum End {
    /// The peer has not looked at the request, and says so.
    Refused,
    Reset(ErrorCode),
    /// The connection is over.
    Lost,
}

/// What the two sides of a connection do differently.
pub(super) trait Side: Sized + 'static {
    /// What is kept for an open stream.
    type Stream;

    fn inbox(stream: &Self::Stream) -> &Inbox;

    /// The head of a message: a request, or a response.
    fn head(link: &Rc<Link<Self>>, id: u32, headers: Vec<HeaderField>, end: bool);

    /// The stream has ended before its time. It is no longer in the table.
    fn ended(stream: &Self::Stream, why: End);

    /// The peer takes no more streams.
    fn going_away(&self) {}

    /// Something has arrived.
    fn heard(_: &Link<Self>) {}
}

/// One connection.
pub(super) struct Link<S: Side> {
    pub side: S,
    pub conn: RefCell<Connection>,
    streams: RefCell<HashMap<u32, Rc<S::Stream>>>,
    /// Output is pending.
    out: Notify,
    /// The flusher wrote some output (the reader may feed held-back input again).
    flushed: Notify,
    /// Asks the reader to stop.
    stop: Notify,
    closed: Cell<bool>,
    /// Loop time of the last bytes from the peer.
    last_read: Cell<Instant>,
    /// Zero of the state machine's clock.
    epoch: Instant,
}

impl<S: Side> Link<S> {
    pub fn new(conn: Connection, side: S, epoch: Instant) -> Rc<Link<S>> {
        let link = Link {
            side,
            conn: RefCell::new(conn),
            streams: RefCell::default(),
            out: Notify::default(),
            flushed: Notify::default(),
            stop: Notify::default(),
            closed: Cell::new(false),
            last_read: Cell::new(rt::now()),
            epoch,
        };
        link.flush_soon(); // our SETTINGS
        Rc::new(link)
    }

    pub fn flush_soon(&self) {
        self.out.notify();
    }

    /// Ends the connection; what is queued is still written.
    pub fn stop(&self) {
        self.stop.notify();
    }

    pub fn is_closed(&self) -> bool {
        self.closed.get()
    }

    pub fn last_read(&self) -> Instant {
        self.last_read.get()
    }

    pub fn open_streams(&self) -> usize {
        self.conn.borrow().open_streams()
    }

    pub fn now_ms(&self) -> u64 {
        rt::now().saturating_duration_since(self.epoch).as_millis() as u64
    }

    /// Starts keeping what arrives on a stream.
    pub fn register(&self, id: u32, stream: Rc<S::Stream>) {
        self.streams.borrow_mut().insert(id, stream);
    }

    pub fn stream(&self, id: u32) -> Option<Rc<S::Stream>> {
        self.streams.borrow().get(&id).cloned()
    }

    /// Forgets a stream and what is left of its body, also with the one who was at work on it:
    /// a body that is cut must not cost the connection a part of its window.
    pub fn unregister(&self, id: u32) -> Option<Rc<S::Stream>> {
        let stream = self.streams.borrow_mut().remove(&id)?;
        self.credit(id, S::inbox(&stream).owed.take());
        Some(stream)
    }

    /// `n` bytes of a stream's body, taken from `inbox`, have left our memory: the peer may send
    /// as many more.
    pub fn consumed(&self, id: u32, inbox: &Inbox, n: usize) {
        let n = n.min(inbox.owed.get());
        inbox.owed.set(inbox.owed.get() - n);
        self.credit(id, n);
    }

    fn credit(&self, id: u32, n: usize) {
        if n > 0 {
            self.conn.borrow_mut().consumed(id, n);
            self.flush_soon();
        }
    }

    /// Hands out every queued event; returns how many there were.
    fn dispatch(self: &Rc<Self>) -> usize {
        let mut count = 0;
        loop {
            let ev = self.conn.borrow_mut().poll_event();
            let Some(ev) = ev else { return count };
            count += 1;
            match ev {
                Event::Request { stream, headers, end_stream } | Event::Response { stream, headers, end_stream } => {
                    S::head(self, stream, headers, end_stream);
                }
                Event::Data { stream, data, end_stream } => match self.stream(stream) {
                    Some(st) => S::inbox(&st).push(data, end_stream),
                    None => self.credit(stream, data.len()), // nobody waits for it any more
                },
                Event::Trailers { stream, headers } => {
                    if let Some(st) = self.stream(stream) {
                        let inbox = S::inbox(&st);
                        inbox.trailers.replace(headers);
                        inbox.push(Vec::new(), true);
                    }
                }
                Event::Reset { stream, code, by_peer } => {
                    if let Some(st) = self.unregister(stream) {
                        let refused = by_peer && code == ErrorCode::REFUSED_STREAM;
                        S::ended(&st, if refused { End::Refused } else { End::Reset(code) });
                    }
                }
                Event::Writable { stream } => {
                    if let Some(st) = self.stream(stream) {
                        S::inbox(&st).writable.notify();
                    }
                }
                Event::GoAway { .. } => self.side.going_away(),
            }
        }
    }

    /// Serves the connection until it ends. `first` holds bytes already read. A peer that takes
    /// nothing for `write_timeout` is gone.
    pub async fn run<C: AsyncStream + 'static>(self: &Rc<Self>, io: Rc<C>, first: Buf, write_timeout: Duration) {
        let flusher = rt::spawn(flush(self.clone(), io.clone(), write_timeout));
        self.read(&*io, first).await;
        // Wind down: end the streams, write what is queued (GOAWAY), close.
        self.closed.set(true);
        let left: Vec<_> = self.streams.borrow_mut().drain().collect();
        for (_, st) in left {
            S::ended(&st, End::Lost);
        }
        self.flush_soon();
        let _ = rt::timeout(Duration::from_secs(1), async {
            while !self.conn.borrow().pending_output().is_empty() {
                self.flushed.wait().await;
            }
        })
        .await;
        flusher.abort();
        let _ = io.shutdown_write().await;
    }

    async fn read<C: AsyncStream>(self: &Rc<Self>, io: &C, first: Buf) {
        let mut buf = first;
        loop {
            // Feed everything buffered; the connection may stop early under backpressure.
            let fed = self.conn.borrow_mut().feed(buf.as_slice(), self.now_ms());
            if let Ok(n) = fed {
                buf.advance(n);
            }
            let events = self.dispatch();
            S::heard(self);
            self.flush_soon();
            // On an error a GOAWAY is queued; `run` flushes it.
            let Ok(consumed) = fed else { return };
            if self.conn.borrow().is_closed() {
                return;
            }
            if !buf.is_empty() && (consumed > 0 || events > 0) {
                continue; // more complete frames may follow (or the event queue had filled up)
            }
            if !buf.is_empty() && !self.conn.borrow().pending_output().is_empty() {
                // `feed` held input back because our output is not written yet: wait for the
                // flusher, not for the peer (which is waiting for us).
                self.flushed.wait().await;
                if self.closed.get() {
                    return;
                }
                continue;
            }
            buf.compact();
            if buf.spare_mut().is_empty() {
                let cap = buf.capacity();
                buf = crate::io::grow(buf, 2 * cap);
            }
            // Only a stop request interrupts the read: a timeout here would drop the buffer
            // and with it any partial frame.
            let mut recv = pin!(io.recv(buf));
            let mut stop = pin!(self.stop.wait());
            let got = poll_fn(|cx| {
                if stop.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(None);
                }
                recv.as_mut().poll(cx).map(Some)
            })
            .await;
            match got {
                Some((Ok(n), b)) if n > 0 => {
                    self.last_read.set(rt::now());
                    buf = b;
                }
                _ => return,
            }
        }
    }
}

/// Writes the connection's output.
async fn flush<S: Side, C: AsyncStream>(link: Rc<Link<S>>, io: Rc<C>, limit: Duration) {
    loop {
        let chunk = {
            let c = link.conn.borrow();
            let out = c.pending_output();
            (!out.is_empty()).then(|| out[..out.len().min(64 * 1024)].to_vec())
        };
        let Some(bytes) = chunk else {
            if link.closed.get() {
                return;
            }
            link.out.wait().await;
            continue;
        };
        let n = bytes.len();
        if crate::io::send(&*io, Buf::from_vec(bytes), limit.into()).await.is_err() {
            link.closed.set(true);
            link.stop.notify();
            link.flushed.notify();
            return;
        }
        link.conn.borrow_mut().consume_output(n);
        link.dispatch(); // streams that waited for room in the output
        link.flushed.notify();
    }
}
