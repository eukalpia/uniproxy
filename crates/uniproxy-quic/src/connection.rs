//! A connection for the one who uses it. Only [`Connection::changed`] waits: a task waits for a
//! change, takes the events, reads and writes what it can, and waits again.

use std::any::Any;
use std::cell::{Cell, RefCell};
use std::future::poll_fn;
use std::net::SocketAddr;
use std::rc::Rc;
use std::task::{Poll, Waker};
use std::time::{Duration, Instant};

use bytes::Bytes;
use quinn_proto::crypto::rustls::HandshakeData;
use quinn_proto::{ConnectionError, Dir, ReadError, SendStream, StreamEvent, StreamId, VarInt, WriteError};
use rustls::pki_types::CertificateDer;
use uniproxy_rt as rt;

use crate::figures::Figures;
use crate::link::Link;

/// A connection whose handshake is complete, or whose client may be heard before that ([`Connection::is_early`]). When it is dropped, the peer hears that it is closed.
pub struct Connection {
    link: Rc<Link>,
    /// [`Connection::close`] was called, and [`Lost::ByUs`] was not told yet.
    closed_by_us: Cell<bool>,
    /// The peer address proven during the handshake.
    accepted_from: SocketAddr,
    /// Our local address that the handshake arrived on.
    accepted_to: SocketAddr,
    /// When its handshake was complete.
    ready: Instant,
    /// The handshake is over. (That it does not go on is not enough: a connection may break before the end of it.)
    is_complete: Cell<bool>,
    /// Those who wait for that ([`Connection::established`]).
    waiting: RefCell<Vec<Waker>>,
}

/// What has happened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// The peer has opened a stream. Nothing is told of the stream before that. There may be something to read on
    /// it already, for which no [`Event::Readable`] comes.
    Opened(u64),
    /// There is something to read on a stream: bytes, its end, or that it was given up.
    Readable(u64),
    /// A stream that took no more bytes takes some again.
    Writable(u64),
    /// The peer does not want the rest of what is sent on a stream.
    Stopped { stream: u64, code: u64 },
    /// The peer has got all of a stream that was finished.
    Delivered(u64),
    /// The peer allows more streams than before.
    MayOpen,
    /// The connection is over. Nothing comes after this.
    Lost(Lost),
}

/// Why a connection is over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lost {
    /// The peer has closed it, with this code of the protocol that is spoken over QUIC.
    Closed(u64),
    /// Nothing came for too long.
    TimedOut,
    /// By [`Connection::close`].
    ByUs,
    /// The peer has broken the rules, or it has forgotten the connection.
    Failed(String),
}

/// What comes after the bytes that [`Connection::read`] has given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Read {
    /// As many as were asked for have come. There may be more.
    More,
    /// Nothing now. [`Event::Readable`] tells when to look again.
    Nothing,
    /// The end of the stream. It is forgotten.
    End,
    /// The peer has given the stream up, with this code. It is forgotten.
    Reset(u64),
    /// There is no such stream, or not any more.
    Unknown,
}

/// A stream does not take bytes: the peer has stopped it, or it is over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotWanted;

/// A stream by its number. Codes and numbers have 62 bits in QUIC; what is larger names nothing.
fn stream(id: u64) -> StreamId {
    code(id).into()
}

fn code(n: u64) -> VarInt {
    VarInt::from_u64(n).unwrap_or(VarInt::MAX)
}

impl Connection {
    pub(crate) fn new(link: Rc<Link>) -> Connection {
        let accepted_from = link.quic.borrow().remote_address();
        let accepted_to = link.endpoint.local_addr(link.quic.borrow().local_ip());
        Connection { link, closed_by_us: Cell::new(false), accepted_from, accepted_to, ready: rt::now(), is_complete: Cell::new(false), waiting: RefCell::default() }
    }

    /// Its handshake is complete now, or, with early data, will be.
    pub(crate) fn ready(mut self, is_complete: bool) -> Connection {
        (self.ready, self.is_complete) = (rt::now(), Cell::new(is_complete));
        self
    }

    /// Of a client that waits to be let in. Until somebody asks for its events, little of what it sends is
    /// kept, and it sends the rest again.
    pub(crate) fn waiting(mut self, from: SocketAddr, to: SocketAddr) -> Connection {
        self.link.begins_to_wait();
        self.accepted_from = from;
        self.accepted_to = to;
        self
    }

    /// Whether the peer sends on a stream.
    fn receives_on(&self, id: StreamId) -> bool {
        id.dir() == Dir::Bi || id.initiator() != self.link.quic.borrow().side()
    }

    /// Whether we send on a stream.
    fn sends_on(&self, id: StreamId) -> bool {
        id.dir() == Dir::Bi || id.initiator() == self.link.quic.borrow().side()
    }

    /// Sends what there is to send and waits until something happens: there may be an event, or
    /// [`Connection::wake`] was called. One task at a time.
    pub async fn changed(&self) {
        self.link.wait(None).await;
    }

    /// Whether something has happened since [`Connection::changed`] or was written, that is: whether it
    /// would not wait.
    pub fn has_news(&self) -> bool {
        self.link.woken.is_set()
    }

    /// Lets the task in [`Connection::changed`] go on, which sends what others have written.
    pub fn wake(&self) {
        self.link.woken.notify();
    }

    /// How much longer the client may wait to be let in. Nobody looks after a connection meanwhile: whether
    /// the client is still there is not known.
    pub fn patience(&self) -> Duration {
        (self.ready + self.link.endpoint.shared.settings.admission_timeout).saturating_duration_since(rt::now())
    }

    /// Whether the client has sent early data that was taken (0-RTT). It may be the repetition of what somebody has recorded as
    /// long as the handshake is [not over](Connection::is_pending).
    pub fn is_early(&self) -> bool {
        self.link.quic.borrow().has_0rtt()
    }

    /// Whether the handshake is not over, as far as the [events](Connection::event) that were taken tell.
    pub fn is_pending(&self) -> bool {
        !self.is_complete.get()
    }

    /// Waits until the handshake is over, or the connection is, while somebody else takes the events. `false`: it will not be.
    pub async fn established(&self) -> bool {
        poll_fn(|cx| {
            if !self.is_pending() || self.is_closed() {
                return Poll::Ready(!self.is_pending());
            }
            let mut waiting = self.waiting.borrow_mut();
            if !waiting.iter().any(|waker| waker.will_wake(cx.waker())) {
                waiting.push(cx.waker().clone());
            }
            Poll::Pending
        })
        .await
    }

    /// The next thing that has happened.
    pub fn event(&self) -> Option<Event> {
        let event = self.next_event();
        if !self.waiting.borrow().is_empty() && (!self.is_pending() || self.is_closed()) {
            self.waiting.take().into_iter().for_each(Waker::wake);
        }
        event
    }

    fn next_event(&self) -> Option<Event> {
        self.link.is_let_in();
        let mut quic = self.link.quic.borrow_mut();
        // New streams come first: the library may have events of one that it has not told about. (When the
        // connection is over, nobody needs them.)
        if !quic.is_closed() {
            let opened = quic.streams().accept(Dir::Uni).or_else(|| quic.streams().accept(Dir::Bi));
            if let Some(id) = opened {
                return Some(Event::Opened(id.into()));
            }
        }
        while let Some(event) = quic.poll() {
            return Some(match event {
                quinn_proto::Event::Stream(StreamEvent::Readable { id }) => Event::Readable(id.into()),
                quinn_proto::Event::Stream(StreamEvent::Writable { id }) => Event::Writable(id.into()),
                quinn_proto::Event::Stream(StreamEvent::Finished { id }) => Event::Delivered(id.into()),
                quinn_proto::Event::Stream(StreamEvent::Stopped { id, error_code }) => {
                    Event::Stopped { stream: id.into(), code: error_code.into() }
                }
                quinn_proto::Event::Stream(StreamEvent::Available { .. }) => Event::MayOpen,
                quinn_proto::Event::ConnectionLost { reason } => Event::Lost(reason.into()),
                quinn_proto::Event::Connected => {
                    self.is_complete.set(true);
                    continue;
                }
                _ => continue, // new streams were asked for above; datagrams are not taken
            });
        }
        self.closed_by_us.replace(false).then_some(Event::Lost(Lost::ByUs))
    }

    /// Adds the next bytes of a stream to `into`, at most `most`, and tells what comes after them.
    /// What is not read stays with the peer: it may send no more than the windows of
    /// [`crate::Settings`].
    pub fn read(&self, id: u64, most: usize, into: &mut Vec<Bytes>) -> Read {
        let id = stream(id);
        if !self.receives_on(id) {
            return Read::Unknown;
        }
        let mut quic = self.link.quic.borrow_mut();
        let mut stream = quic.recv_stream(id);
        let Ok(mut chunks) = stream.read(true) else { return Read::Unknown };
        let mut left = most;
        let next = loop {
            if left == 0 {
                break Read::More;
            }
            match chunks.next(left) {
                Ok(Some(chunk)) => {
                    left -= chunk.bytes.len();
                    into.push(chunk.bytes);
                }
                Ok(None) => break Read::End,
                Err(ReadError::Blocked) => break Read::Nothing,
                Err(ReadError::Reset(code)) => break Read::Reset(code.into()),
            }
        };
        // The peer may get more window, which has to be sent. (While the network takes nothing, the
        // library says so each time, also when nothing was read.)
        if chunks.finalize().should_transmit() && (left < most || next != Read::Nothing) {
            self.link.woken.notify();
        }
        next
    }

    /// Opens a stream, if the peer allows one more ([`Event::MayOpen`]).
    pub fn open(&self, both_ways: bool) -> Option<u64> {
        let dir = if both_ways { Dir::Bi } else { Dir::Uni };
        self.link.quic.borrow_mut().streams().open(dir).map(u64::from)
    }

    /// Writes `data` as far as it is taken now, and tells how many bytes that is; they are gone
    /// from `data`. [`Event::Writable`] tells when the rest may follow.
    pub fn write(&self, id: u64, data: &mut [Bytes]) -> Result<usize, NotWanted> {
        let len = data.iter().map(Bytes::len).sum();
        self.write_with(id, len, |stream, _| stream.write_chunks(data).map(|written| written.bytes))
    }

    /// The same with a copy of `data`: only of as much as is taken.
    pub fn write_copy(&self, id: u64, data: &[u8]) -> Result<usize, NotWanted> {
        self.write_with(id, data.len(), |stream, taken| stream.write(&data[taken..]))
    }

    /// Has `write` write until all `len` bytes are taken, or until the library refuses more: only
    /// after a refusal does it tell when to go on. `write` hears how many bytes are taken already.
    fn write_with(
        &self,
        id: u64,
        len: usize,
        mut write: impl FnMut(&mut SendStream<'_>, usize) -> Result<usize, WriteError>,
    ) -> Result<usize, NotWanted> {
        let id = stream(id);
        if !self.sends_on(id) {
            return Err(NotWanted);
        }
        let mut quic = self.link.quic.borrow_mut();
        let mut stream = quic.send_stream(id);
        let mut taken = 0;
        loop {
            match write(&mut stream, taken) {
                Ok(n) => taken += n,
                Err(WriteError::Blocked) => return Ok(taken),
                Err(_) => return Err(NotWanted),
            }
            if taken >= len {
                return Ok(taken);
            }
        }
    }

    /// All of a stream has been written.
    pub fn finish(&self, id: u64) -> Result<(), NotWanted> {
        let id = stream(id);
        if !self.sends_on(id) {
            return Err(NotWanted);
        }
        self.link.quic.borrow_mut().send_stream(id).finish().map_err(|_| NotWanted)
    }

    /// Gives up sending on a stream. Nothing happens if it is over.
    pub fn reset(&self, id: u64, with: u64) {
        let id = stream(id);
        if self.sends_on(id) {
            let _ = self.link.quic.borrow_mut().send_stream(id).reset(code(with));
        }
    }

    /// Asks the peer not to send more on a stream, which is not read any more. Nothing happens if
    /// it is over.
    pub fn stop(&self, id: u64, with: u64) {
        let id = stream(id);
        if self.receives_on(id) {
            let _ = self.link.quic.borrow_mut().recv_stream(id).stop(code(with));
        }
    }

    /// Streams with a higher number are sent first. All begin with 0.
    pub fn prioritize(&self, id: u64, priority: i32) {
        let id = stream(id);
        if self.sends_on(id) {
            let _ = self.link.quic.borrow_mut().send_stream(id).set_priority(priority);
        }
    }

    /// Asks the peer for a sign of life, so that the connection does not end because it is silent.
    pub fn ping(&self) {
        self.link.quic.borrow_mut().ping();
        self.wake();
    }

    /// Closes the connection and tells the peer at once, after what may be sent now. The rest of
    /// what was written is lost. Nothing happens if it is over.
    pub fn close(&self, with: u64, reason: &str) {
        if self.is_closed() {
            return;
        }
        self.link.flush();
        self.link.quic.borrow_mut().close(rt::now(), code(with), Bytes::copy_from_slice(reason.as_bytes()));
        self.closed_by_us.set(true);
        self.link.flush();
        self.wake();
    }

    pub fn is_closed(&self) -> bool {
        self.link.quic.borrow().is_closed()
    }

    /// Where the peer is now: the address of a client may change.
    pub fn peer_addr(&self) -> SocketAddr {
        self.link.quic.borrow().remote_address()
    }

    /// The peer address proven during the handshake, unchanged by later path migration.
    pub fn accepted_from(&self) -> SocketAddr {
        self.accepted_from
    }

    /// Our address that the peer talks to: the one of the socket, if the system does not tell more.
    pub fn local_addr(&self) -> SocketAddr {
        self.link.endpoint.local_addr(self.link.quic.borrow().local_ip())
    }

    /// Our address that the handshake arrived on.
    pub fn accepted_to(&self) -> SocketAddr {
        self.accepted_to
    }

    /// The name of the server that the client asked for (SNI).
    pub fn server_name(&self) -> Option<String> {
        self.handshake()?.server_name
    }

    /// The protocol that was agreed on (ALPN).
    pub fn protocol(&self) -> Option<Vec<u8>> {
        self.handshake()?.protocol
    }

    fn handshake(&self) -> Option<HandshakeData> {
        let data = self.link.quic.borrow().crypto_session().handshake_data()?;
        data.downcast().ok().map(|data| *data)
    }

    /// The certificate of the peer.
    pub fn peer_cert(&self) -> Option<CertificateDer<'static>> {
        let identity: Box<dyn Any> = self.link.quic.borrow().crypto_session().peer_identity()?;
        identity.downcast::<Vec<CertificateDer<'static>>>().ok()?.into_iter().next()
    }

    /// When its handshake began.
    pub fn since(&self) -> Instant {
        self.link.since
    }

    /// The time to the peer and back.
    pub fn rtt(&self) -> Duration {
        self.link.quic.borrow().rtt()
    }

    /// What is known of the way to the peer: the time, and how many packets were lost.
    pub fn path(&self) -> rt::PathState {
        let path = self.link.quic.borrow().stats().path;
        rt::PathState {
            rtt: Some(u32::try_from(path.rtt.as_micros()).unwrap_or(u32::MAX)),
            lost: Some(u32::try_from(path.lost_packets).unwrap_or(u32::MAX)),
            ..rt::PathState::default()
        }
    }

    /// What the library tells of the connection and of its way to the peer.
    pub fn figures(&self) -> Figures {
        let quic = self.link.quic.borrow();
        let stats = quic.stats();
        let path = stats.path;
        Figures {
            handshaking: quic.is_handshaking(),
            closed: quic.is_closed(),
            rtt: path.rtt,
            min_rtt: path.min_rtt,
            cwnd: path.cwnd,
            mtu: path.current_mtu,
            sent_packets: path.sent_packets,
            lost_packets: path.lost_packets,
            lost_bytes: path.lost_bytes,
            congestion_events: path.congestion_events,
        }
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        self.link.is_let_in();
        if rt::try_now().is_none() {
            return; // the thread ends
        }
        self.close(0, "");
        let drained = self.link.quic.borrow().is_drained();
        if drained {
            self.link.flush(); // it timed out, or the peer knows nothing of it: the endpoint forgets it
        } else {
            rt::spawn(self.link.clone().linger());
        }
    }
}

impl From<ConnectionError> for Lost {
    fn from(e: ConnectionError) -> Lost {
        match e {
            ConnectionError::ApplicationClosed(close) => Lost::Closed(close.error_code.into()),
            ConnectionError::TimedOut => Lost::TimedOut,
            ConnectionError::LocallyClosed => Lost::ByUs,
            e => Lost::Failed(e.to_string()),
        }
    }
}
