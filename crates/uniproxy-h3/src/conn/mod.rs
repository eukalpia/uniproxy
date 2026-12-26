//! The connection state machine: control and QPACK streams, request streams, GOAWAY, and the
//! abuse counters. One value per connection, both sides.
//!
//! Invariants:
//! - A stream's state is taken out of `streams` while it is worked on and put back afterwards,
//!   so the handlers can use the rest of the connection without a borrow conflict. A stream
//!   that ends or fails is never put back.
//! - A stream id that has ended is remembered in `tombstones`. Data that the transport still
//!   delivers for it is dropped instead of starting a new stream.
//! - Every connection-level failure goes through `fail`, which queues one event and one
//!   CONNECTION_CLOSE, and marks the connection closed.
//! - Output is queued per call and never merged: each queued `Output::Data` is one whole
//!   frame, so the transport takes it without a copy.

use std::collections::VecDeque;

use crate::config::Settings;
use crate::error::{ConnError, ErrorCode, SendError};
use crate::event::{Event, Output};
use crate::settings::Peer;
use crate::varint;
use uniproxy_h2::ByStream;
use uniproxy_h2::window::WindowCounter;

mod control;
mod fail;
mod head;
mod ingress;
mod request;
mod send;
mod streams;

use streams::Slot;

/// Stream ids that the machine remembers as ended, so that late data for them is dropped.
const TOMBSTONES: usize = 256;
/// Largest GOAWAY stream id a server sends first: the last client-initiated bidirectional
/// stream id (RFC 9114 section 5.2).
const SERVER_GOAWAY_MAX: u64 = varint::MAX - 3;
/// The client's first GOAWAY carries a push id (RFC 9114 section 5.2).
const CLIENT_GOAWAY_MAX: u64 = varint::MAX;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Role {
    Server,
    Client,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Shutdown {
    Running,
    /// The first GOAWAY, with the largest id, was sent.
    Begun,
    /// The second GOAWAY, with the last accepted id, was sent.
    Complete,
}

/// One side of an HTTP/3 connection. See the crate documentation.
pub struct Connection {
    role: Role,
    cfg: Settings,
    closed: Option<ConnError>,

    events: VecDeque<Event>,
    out: VecDeque<Output>,
    /// Bytes of `Output::Data` waiting in `out`.
    out_bytes: usize,

    streams: ByStream<u64, Slot>,
    tombstones: VecDeque<u64>,
    /// Request streams in `streams`.
    open_requests: u32,
    /// The announced lengths of the HEADERS that are not complete on them.
    collecting: usize,
    /// The next request stream id a client opens (RFC 9000 section 2.1: 0, 4, 8, ...).
    next_request: u64,
    /// Requests the server has accepted.
    accepted: u32,
    /// The highest request stream id the server accepted.
    last_accepted: Option<u64>,

    shutdown: Shutdown,
    /// The id of the last GOAWAY we sent.
    our_goaway: Option<u64>,
    /// The id of the last GOAWAY the peer sent.
    peer_goaway: Option<u64>,
    /// The peer's SETTINGS, once they arrived.
    peer: Option<Peer>,
    /// Peer streams of the control and QPACK kinds, which exist at most once each.
    peer_control: Option<u64>,
    peer_encoder: Option<u64>,
    peer_decoder: Option<u64>,
    /// The largest push id the client allowed with MAX_PUSH_ID (server side).
    max_push_id: Option<u64>,

    peer_resets: WindowCounter,
    own_resets: WindowCounter,
    control_frames: WindowCounter,
    empty_frames: WindowCounter,
    unknown_frames: WindowCounter,
    unknown_streams: WindowCounter,
    qpack_decoder_instructions: WindowCounter,
    /// How often the peer has gone against the protocol.
    glitches: u32,
    /// See [`Connection::forgive`].
    forgives: bool,
}

impl Connection {
    /// A server side: it answers requests and never pushes.
    pub fn server(settings: Settings) -> Self {
        Self::new(Role::Server, settings)
    }

    /// A client side: it sends requests with [`Connection::open`].
    pub fn client(settings: Settings) -> Self {
        Self::new(Role::Client, settings)
    }

    fn new(role: Role, cfg: Settings) -> Self {
        let mut c = Self {
            role,
            cfg,
            closed: None,
            events: VecDeque::new(),
            out: VecDeque::new(),
            out_bytes: 0,
            streams: ByStream::default(),
            tombstones: VecDeque::new(),
            open_requests: 0,
            collecting: 0,
            next_request: 0,
            accepted: 0,
            last_accepted: None,
            shutdown: Shutdown::Running,
            our_goaway: None,
            peer_goaway: None,
            peer: None,
            peer_control: None,
            peer_encoder: None,
            peer_decoder: None,
            max_push_id: None,
            peer_resets: WindowCounter::default(),
            own_resets: WindowCounter::default(),
            control_frames: WindowCounter::default(),
            empty_frames: WindowCounter::default(),
            unknown_frames: WindowCounter::default(),
            unknown_streams: WindowCounter::default(),
            qpack_decoder_instructions: WindowCounter::default(),
            glitches: 0,
            forgives: false,
        };
        c.open_local_uni_streams();
        c
    }

    /// Our control stream, then the QPACK encoder and decoder streams. Each opens with its
    /// stream type (RFC 9114 section 6.2, RFC 9204 section 4.2), and the control stream starts
    /// with SETTINGS.
    fn open_local_uni_streams(&mut self) {
        let base = match self.role {
            Role::Server => 3,
            Role::Client => 2,
        };
        for (k, stream_type) in [(0u64, 0x00u64), (1, 0x02), (2, 0x03)] {
            let stream = base + 4 * k;
            self.out.push_back(Output::Open { stream });
            let mut buf = Vec::new();
            varint::encode(&mut buf, stream_type);
            if k == 0 {
                let mut payload = Vec::new();
                crate::settings::encode_payload(&self.cfg, self.role == Role::Server, &mut payload);
                crate::frame::write_header(&mut buf, crate::frame::SETTINGS, payload.len() as u64);
                buf.extend_from_slice(&payload);
            }
            self.push_data(stream, buf, false);
        }
    }

    /// The id of our control stream.
    fn control_id(&self) -> u64 {
        match self.role {
            Role::Server => 3,
            Role::Client => 2,
        }
    }

    /// Whether `stream` was initiated by us (RFC 9000 section 2.1: bit 0 names the initiator).
    fn is_ours(&self, stream: u64) -> bool {
        let by_server = stream & 1 == 1;
        match self.role {
            Role::Server => by_server,
            Role::Client => !by_server,
        }
    }

    /// The next event for the application.
    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// The next thing for the transport to do, in order.
    pub fn poll_output(&mut self) -> Option<Output> {
        let out = self.out.pop_front()?;
        if let Output::Data { data, .. } = &out {
            self.out_bytes = self.out_bytes.saturating_sub(data.len());
        }
        Some(out)
    }

    /// Begins a graceful shutdown: a GOAWAY with the largest id, which tells the peer to stop
    /// starting requests while the ones in flight finish (RFC 9114 section 5.2). Call
    /// [`Connection::complete_shutdown`] later to say which ones were accepted.
    pub fn begin_shutdown(&mut self) {
        if self.closed.is_some() || self.shutdown != Shutdown::Running {
            return;
        }
        let id = match self.role {
            Role::Server => SERVER_GOAWAY_MAX,
            Role::Client => CLIENT_GOAWAY_MAX,
        };
        self.write_goaway(id);
        self.our_goaway = Some(id);
        self.shutdown = Shutdown::Begun;
    }

    /// Ends a graceful shutdown: a GOAWAY with the id after the last request accepted, so that
    /// the peer knows which requests will be answered. Requests with a higher id are refused.
    pub fn complete_shutdown(&mut self) {
        if self.closed.is_some() || self.shutdown != Shutdown::Begun {
            return;
        }
        let id = match self.role {
            // (After the last stream that there can be, there is no number.)
            Role::Server => self.last_accepted.map_or(0, |id| (id + 4).min(SERVER_GOAWAY_MAX)),
            Role::Client => 0,
        };
        self.write_goaway(id);
        self.our_goaway = Some(id);
        self.shutdown = Shutdown::Complete;
    }

    /// Closes the connection with a code, at once. Nothing more is sent on streams.
    pub fn close(&mut self, code: ErrorCode, reason: &'static str) {
        if self.closed.is_some() {
            return;
        }
        self.closed = Some(ConnError { code, reason });
        self.out.push_back(Output::Close { code, reason });
    }

    /// The transport has closed the connection. Nothing is queued.
    pub fn on_connection_closed(&mut self) {
        if self.closed.is_none() {
            self.closed = Some(ConnError {
                code: ErrorCode::H3_NO_ERROR,
                reason: "transport closed",
            });
        }
    }

    /// Whether the connection has failed or was closed.
    pub fn is_closed(&self) -> bool {
        self.closed.is_some()
    }

    /// Request streams the machine holds.
    pub fn open_streams(&self) -> usize {
        self.open_requests as usize
    }

    /// Resets any server-side request stream that has stayed in `Phase::Head` for at least
    /// `max_age_ms`, releasing its stream slot and buffered header bytes.
    pub fn expire_incomplete_heads(&mut self, max_age_ms: u64, now_ms: u64) -> Result<(), ConnError> {
        if let Some(e) = self.closed {
            return Err(e);
        }
        if self.role != Role::Server {
            return Ok(());
        }
        let mut stale = Vec::new();
        for (&id, slot) in &self.streams {
            if let Slot::Request(req) = slot
                && req.phase == request::Phase::Head
                && now_ms.saturating_sub(req.head_since) >= max_age_ms
            {
                stale.push(id);
            }
        }
        for id in stale {
            if let Some(Slot::Request(req)) = self.streams.remove(&id) {
                self.stream_error(id, &req, ErrorCode::H3_REQUEST_INCOMPLETE, false, now_ms)?;
            }
        }
        Ok(())
    }

    /// As that of HTTP/2: from now on the glitches are only counted (`true`).
    pub fn forgive(&mut self, on: bool) {
        self.forgives = on;
    }

    /// How often the peer has gone against the protocol: with messages that had to be reset, and
    /// with what has ended the connection.
    pub fn glitches(&self) -> u32 {
        self.glitches
    }

    /// Events not yet taken.
    pub fn pending_events(&self) -> usize {
        self.events.len()
    }

    /// Bytes waiting in `poll_output`.
    pub fn pending_output_bytes(&self) -> usize {
        self.out_bytes
    }

    /// Whether the peer enables extended CONNECT (RFC 9220). `None` until its SETTINGS arrive.
    pub fn takes_connect_protocol(&self) -> Option<bool> {
        self.peer.map(|p| p.connect_protocol)
    }

    /// The last GOAWAY id the peer sent.
    pub fn peer_goaway(&self) -> Option<u64> {
        self.peer_goaway
    }

    /// No more input is taken until events are.
    fn is_full(&self) -> bool {
        self.events.len() >= self.cfg.max_pending_events
    }

    /// Fails when the connection is closed.
    fn check_open(&self) -> Result<(), SendError> {
        if self.closed.is_some() {
            Err(SendError::Closed)
        } else {
            Ok(())
        }
    }

    /// Records a stream id as ended.
    fn tombstone(&mut self, stream: u64) {
        if self.tombstones.len() == TOMBSTONES {
            self.tombstones.pop_front();
        }
        self.tombstones.push_back(stream);
    }
}
