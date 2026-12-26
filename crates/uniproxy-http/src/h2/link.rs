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
use std::future::{Future, poll_fn};
use std::pin::pin;
use std::rc::Rc;
use std::task::Poll;
use std::time::{Duration, Instant};

use uniproxy_buf::Buf;
use uniproxy_h2::ByStream;
use uniproxy_h2conn::{Connection, ErrorCode, Event, Fields};
use uniproxy_rt::{self as rt, AsyncStream};

use crate::mux::{Inbox, Notify};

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
    fn head(link: &Rc<Link<Self>>, id: u32, headers: Fields, end: bool);

    /// The stream has ended before its time. It is no longer in the table.
    fn ended(stream: &Self::Stream, why: End);

    /// The peer takes no more streams.
    fn going_away(&self) {}

    /// Something has arrived.
    fn heard(_: &Link<Self>) {}

    /// Whether glitches are forgiven now, see [`Connection::forgive`].
    fn forgives(&self) -> bool {
        false
    }

    /// The peer has gone against the protocol so that the connection had to end.
    fn failed(&self) {}
}

/// One connection.
pub(super) struct Link<S: Side> {
    pub side: S,
    pub conn: RefCell<Connection>,
    streams: RefCell<ByStream<u32, Rc<S::Stream>>>,
    /// Output is pending.
    out: Notify,
    /// The flusher wrote some output (the reader may feed held-back input again).
    flushed: Notify,
    /// Asks the reader to stop.
    stop: Notify,
    closed: Cell<bool>,
    /// The flusher could not write to the peer.
    write_failed: Cell<bool>,
    /// Loop time of the last bytes from the peer.
    last_read: Cell<Instant>,
    /// Zero of the state machine's clock.
    epoch: Instant,
    /// `idle_ping`: a peer that has said nothing for so long is asked whether it is still there.
    ping_every: Option<Duration>,
    asked: Cell<Instant>,
}

/// How often the timers of a connection are looked at.
const TICK: Duration = Duration::from_millis(500);

impl<S: Side> Link<S> {
    pub fn new(conn: Connection, side: S, epoch: Instant, ping_every: Option<Duration>) -> Rc<Link<S>> {
        let link = Link {
            side,
            conn: RefCell::new(conn),
            streams: RefCell::default(),
            out: Notify::default(),
            flushed: Notify::default(),
            stop: Notify::default(),
            closed: Cell::new(false),
            write_failed: Cell::new(false),
            last_read: Cell::new(rt::now()),
            epoch,
            ping_every,
            asked: Cell::new(rt::now()),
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

    /// When [`tick`](Self::tick) is due again.
    pub fn next_tick(&self) -> Duration {
        self.ping_every.map_or(TICK, |every| every.clamp(Duration::from_millis(10), TICK))
    }

    /// The timers of the connection: the acknowledgement of our SETTINGS, and the question to a peer
    /// that is silent. `false`: one has run out, and the peer is gone.
    pub fn tick(&self) -> bool {
        let sound = self.conn.borrow_mut().tick(self.now_ms()).is_ok() && self.is_there();
        self.flush_soon();
        sound
    }

    /// Whether the peer is there, as far as is known. It is asked when it has been silent for a while,
    /// and when it is as silent after that, it is not.
    fn is_there(&self) -> bool {
        let Some(every) = self.ping_every else { return true };
        let now = rt::now();
        if now.saturating_duration_since(self.last_read.get().max(self.asked.get())) < every {
            return true;
        }
        let mut conn = self.conn.borrow_mut();
        if conn.awaits_answer() {
            return false;
        }
        conn.ping();
        self.asked.set(now);
        true
    }

    /// The streams that somebody is at work on, the one that has just ended included.
    pub fn served(&self) -> usize {
        self.streams.borrow().len()
    }

    pub fn glitches(&self) -> u32 {
        self.conn.borrow().glitches()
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
        self.credit(id, S::inbox(&stream).repay(usize::MAX));
        Some(stream)
    }

    /// `n` bytes of a stream's body, taken from `inbox`, have left our memory: the peer may send
    /// as many more.
    pub fn consumed(&self, id: u32, inbox: &Inbox, n: usize) {
        self.credit(id, inbox.repay(n));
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
                        S::inbox(&st).close(headers);
                    }
                }
                Event::Reset { stream, code, by_peer } => {
                    if let Some(st) = self.unregister(stream) {
                        if by_peer {
                            S::inbox(&st).broken_off(code.0.into());
                        }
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
        if !self.write_failed.get() {
            self.flush_soon();
            let _ = rt::timeout(Duration::from_secs(1), async {
                while !self.write_failed.get() && !self.conn.borrow().pending_output().is_empty() {
                    self.flushed.wait().await;
                }
            })
            .await;
        }
        flusher.abort();
        // Do not attempt shutdown_write when the peer already stopped taking bytes.
        if !self.write_failed.get() && self.conn.borrow().pending_output().is_empty() {
            // (Over TLS that writes too, and a peer that takes nothing would never let it end.)
            let _ = rt::timeout(Duration::from_secs(1), pin!(io.shutdown_write())).await;
        }
    }

    async fn read<C: AsyncStream>(self: &Rc<Self>, io: &C, first: Buf) {
        let mut buf = first;
        loop {
            // Feed everything buffered; the connection may stop early under backpressure.
            let fed = {
                let mut conn = self.conn.borrow_mut();
                conn.forgive(self.side.forgives());
                conn.feed(buf.as_slice(), self.now_ms())
            };
            if let Ok(n) = fed {
                buf.advance(n);
            }
            let events = self.dispatch();
            S::heard(self);
            self.flush_soon();
            // On an error a GOAWAY is queued; `run` flushes it.
            let Ok(consumed) = fed else { return self.side.failed() };
            // The same for what was well-formed, and refused once too often when somebody looked at it.
            if self.conn.borrow().is_closed() {
                return self.side.failed();
            }
            if !buf.is_empty() && (consumed > 0 || events > 0) {
                continue; // more complete frames may follow (or the event queue had filled up)
            }
            if !buf.is_empty() && self.conn.borrow().is_output_full() {
                // `feed` held input back because our output is full: wait for the
                // flusher, not for the peer (which is waiting for us).
                let (mut flushed, mut stop) = (pin!(self.flushed.wait()), pin!(self.stop.wait()));
                let stopped = poll_fn(|cx| match stop.as_mut().poll(cx) {
                    Poll::Ready(()) => Poll::Ready(true),
                    Poll::Pending => flushed.as_mut().poll(cx).map(|()| false),
                });
                if stopped.await || self.closed.get() {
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
            link.write_failed.set(true);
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

#[cfg(test)]
mod tests {
    use std::future::pending;
    use std::io;

    use uniproxy_h2conn::Settings;

    use super::*;

    struct DummySide;

    impl Side for DummySide {
        type Stream = Inbox;
        fn inbox(stream: &Inbox) -> &Inbox {
            stream
        }
        fn head(_: &Rc<Link<Self>>, _: u32, _: Fields, _: bool) {}
        fn ended(_: &Inbox, _: End) {}
    }

    struct StalledPeer {
        stall_writes: bool,
        shutdown_called: Cell<bool>,
    }

    impl AsyncStream for StalledPeer {
        async fn recv(&self, buf: Buf) -> (io::Result<usize>, Buf) {
            if self.stall_writes {
                pending::<()>().await;
                unreachable!()
            }
            (Ok(0), buf)
        }

        async fn send_all(&self, buf: Buf) -> (io::Result<()>, Buf) {
            if self.stall_writes {
                pending::<()>().await;
                unreachable!()
            }
            (Ok(()), buf)
        }

        async fn shutdown_write(&self) -> io::Result<()> {
            self.shutdown_called.set(true);
            pending().await
        }
    }

    #[test]
    fn write_timeout_skips_drain_and_shutdown_write() {
        rt::block_on(async {
            let io = Rc::new(StalledPeer { stall_writes: true, shutdown_called: Cell::new(false) });
            let link = Link::new(Connection::server(Settings::default()), DummySide, rt::now(), None);
            let started = Instant::now();
            link.run(io.clone(), rt::buf_pool().get(), Duration::from_millis(50)).await;
            let elapsed = started.elapsed();
            assert!(!io.shutdown_called.get(), "shutdown_write must not run after a write failure");
            assert!(elapsed < Duration::from_millis(500), "wind-down took too long: {elapsed:?}");
        });
    }

    #[test]
    fn shutdown_write_is_bounded_on_normal_close() {
        rt::block_on(async {
            let io = Rc::new(StalledPeer { stall_writes: false, shutdown_called: Cell::new(false) });
            let link = Link::new(Connection::server(Settings::default()), DummySide, rt::now(), None);
            let started = Instant::now();
            link.run(io.clone(), rt::buf_pool().get(), Duration::from_millis(50)).await;
            let elapsed = started.elapsed();
            assert!(io.shutdown_called.get());
            assert!(elapsed < Duration::from_millis(1800), "shutdown_write hung: {elapsed:?}");
        });
    }

    struct SplitFramePeer {
        chunks: RefCell<std::collections::VecDeque<Vec<u8>>>,
    }

    impl AsyncStream for SplitFramePeer {
        async fn recv(&self, mut buf: Buf) -> (io::Result<usize>, Buf) {
            if let Some(chunk) = self.chunks.borrow_mut().pop_front() {
                let n = buf.append(&chunk);
                return (Ok(n), buf);
            }
            (Ok(0), buf)
        }

        async fn send_all(&self, _buf: Buf) -> (io::Result<()>, Buf) {
            pending().await
        }

        async fn shutdown_write(&self) -> io::Result<()> {
            Ok(())
        }
    }

    struct CountingSide {
        heads: Cell<usize>,
    }

    impl Side for CountingSide {
        type Stream = Inbox;
        fn inbox(stream: &Inbox) -> &Inbox {
            stream
        }
        fn head(link: &Rc<Link<Self>>, _: u32, _: Fields, _: bool) {
            link.side.heads.set(link.side.heads.get() + 1);
        }
        fn ended(_: &Inbox, _: End) {}
    }

    #[test]
    fn partial_frame_continues_reading_while_output_is_not_full() {
        rt::block_on(async {
            // Client preface + empty SETTINGS + minimal indexed GET request (stream 1),
            // split mid-frame while the server's initial SETTINGS is still unflushed (< max_pending_output).
            let mut client = Connection::client(Settings::default());
            client.open(&[(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", b"example.com")], true).unwrap();
            let wire = client.pending_output().to_vec();
            let split = 28; // inside the 9-byte SETTINGS frame header after the 24-byte preface
            let io = Rc::new(SplitFramePeer {
                chunks: RefCell::new(std::collections::VecDeque::from([wire[..split].to_vec(), wire[split..].to_vec()])),
            });
            let link = Link::new(Connection::server(Settings::default()), CountingSide { heads: Cell::new(0) }, rt::now(), None);
            link.run(io, rt::buf_pool().get(), Duration::from_millis(200)).await;
            assert_eq!(link.side.heads.get(), 1, "reader stalled on partial frame instead of reading remaining bytes");
        });
    }

    /// Refuses every request, and counts how often it hears that the connection had to end.
    #[derive(Default)]
    struct Refuses {
        told: Cell<u32>,
    }

    impl Side for Refuses {
        type Stream = Inbox;
        fn inbox(stream: &Inbox) -> &Inbox {
            stream
        }
        fn head(link: &Rc<Link<Self>>, id: u32, _: Fields, _: bool) {
            link.conn.borrow_mut().reject_stream(id, ErrorCode::PROTOCOL_ERROR);
        }
        fn ended(_: &Inbox, _: End) {}
        fn failed(&self) {
            self.told.set(self.told.get() + 1);
        }
    }

    /// Gives what it has at once, and then nothing more.
    struct Speaks(RefCell<Vec<u8>>);

    impl AsyncStream for Speaks {
        async fn recv(&self, _: Buf) -> (io::Result<usize>, Buf) {
            let bytes = self.0.take();
            (Ok(bytes.len()), Buf::from_vec(bytes))
        }

        async fn send_all(&self, buf: Buf) -> (io::Result<()>, Buf) {
            (Ok(()), buf)
        }

        async fn shutdown_write(&self) -> io::Result<()> {
            Ok(())
        }
    }

    /// Each request is refused on its own stream, and with one too many the connection ends: that is told once. A peer
    /// that leaves before has done nothing that is worth telling.
    #[test]
    fn a_connection_that_ends_for_what_was_refused_on_its_streams_has_failed() {
        rt::block_on(async {
            for (requests, told) in [(3, 1), (2, 0)] {
                let mut client = Connection::client(Settings::client());
                for _ in 0..requests {
                    client.open(&[(b":method", b"GET"), (b":scheme", b"http"), (b":path", b"/"), (b":authority", b"a.test")], true).unwrap();
                }
                let io = Rc::new(Speaks(RefCell::new(client.pending_output().to_vec())));
                let mut settings = Settings::default();
                settings.abuse.glitches_threshold = 3;
                let link = Link::new(Connection::server(settings), Refuses::default(), rt::now(), None);
                link.run(io, rt::buf_pool().get(), Duration::from_secs(1)).await;
                assert_eq!((link.side.told.get(), link.conn.borrow().is_closed()), (told, told > 0), "{requests}");
            }
        });
    }
}
