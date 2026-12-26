//! The connection state machine: frame dispatch, header blocks, stream table,
//! flow control in both directions, shutdown, and the abuse counters.
//!
//! Invariants:
//! - Every HPACK block is decoded, even when its stream is refused, discarded
//!   or reset. The dynamic table is shared, so skipping a block would
//!   desynchronise it.
//! - A stream id is "known" when it is at most `highest`. A known id with no
//!   entry in `streams` is either closed normally or recorded as a tombstone
//!   (reset by either side). Tombstones tolerate the frames that are legal in
//!   the race after a reset (RFC 9113 section 5.1).
//! - Every conn-level failure goes through `fail`, which queues one GOAWAY and
//!   marks the connection closed.

use std::collections::VecDeque;

use uniproxy_h2::{ByStream, ErrorCode};
use uniproxy_h2::error::ErrorKind;
use uniproxy_h2::frame::{
    self, DEFAULT_MAX_FRAME_SIZE, EncodeError, Frame, MAX_FRAME_SIZE_LIMIT, MAX_WINDOW_SIZE,
    setting_id,
};
use uniproxy_h2::headers::{MessageKind, is_secret, validate_fields};
use uniproxy_h2::hpack::{DecodeLimits, Decoder, Encoder, Indexing};
use uniproxy_h2::preface::{CLIENT_PREFACE, check_client_preface};

use crate::config::{AbuseLimits, Settings};
use crate::error::{ConnError, SendError};
use crate::event::Event;
use uniproxy_h2::window::WindowCounter;
use crate::stream::{State, Stream};

mod flow;
mod frames;
mod headers;
mod send;
mod streams;

use flow::encoded;

const DEFAULT_WINDOW: u32 = 65_535;
/// RFC 9113 6.5.2: the HPACK table size until the peer says otherwise.
const DEFAULT_TABLE_SIZE: usize = 4096;
/// Stream ids at or above this are not valid (31 bits).
const MAX_STREAM_ID: u32 = MAX_WINDOW_SIZE;
/// Recently reset stream ids remembered so that their in-flight frames are
/// tolerated rather than treated as connection errors.
const TOMBSTONES: usize = 256;
/// Upper bound on the table size we advertise: the peer chooses how much of
/// it to fill, so a larger value is a memory bound we would not enforce.
const MAX_TABLE_SIZE: u32 = 1 << 20;
/// Payload of the PING that asks whether the peer is still there.
const ALIVE_OPAQUE: [u8; 8] = *b"unialive";
/// Payload of the PING that ends a graceful shutdown.
const GRACEFUL_OPAQUE: [u8; 8] = *b"uniproxy";
/// Queued events and output are compacted once this many bytes were consumed.
const COMPACT_AT: usize = 64 * 1024;

/// Which side of the connection we are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Role {
    Server,
    Client,
}

/// One side of an HTTP/2 connection. See the crate documentation.
pub struct Connection {
    role: Role,
    cfg: Settings,
    last_now: u64,
    phase: Phase,
    shutdown: Shutdown,
    closed: Option<ErrorCode>,

    out: Vec<u8>,
    out_start: usize,
    events: VecDeque<Event>,

    streams: ByStream<u32, Stream>,
    /// Highest stream id in use (only clients open streams). Ids above it are idle.
    highest: u32,
    /// Streams the peer has opened on this connection (for `max_total_streams`).
    opened: u32,
    /// Streams that were reset, and whether the peer did it.
    tombstones: VecDeque<Tombstone>,
    block: Option<Block>,

    decoder: Decoder,
    decoder_limit: usize,
    decode_limits: DecodeLimits,
    encoder: Encoder,
    /// Next block must start with a dynamic table size update (RFC 7541 4.2).
    expect_table_update: bool,

    /// Connection receive window as the peer sees it.
    recv_window: i64,
    /// Credit released to the peer's DATA but not yet sent in a WINDOW_UPDATE.
    recv_credit: u32,
    conn_threshold: u32,
    /// The receive window that a new stream begins with. Until the peer has acknowledged our
    /// SETTINGS it may go by the window of RFC 9113, if ours is smaller (section 6.9.3).
    stream_window: u32,
    stream_threshold: u32,
    /// Connection send window: the peer's receive window for our DATA.
    send_window: i64,
    /// `send_data` found the output full. Cleared when half of it has been written.
    out_blocked: bool,
    peer_initial_window: i64,
    peer_max_frame: u32,
    peer_max_header_list: Option<u32>,
    /// How many streams the server lets us open.
    peer_max_streams: u32,
    /// The server takes extended CONNECT (RFC 8441).
    peer_connect_protocol: bool,
    /// The server's GOAWAY: the last stream it will answer.
    peer_goaway: Option<u32>,

    /// Our SETTINGS waiting for an ACK, oldest first. `None` are the first ones, `Some(size)` is a
    /// HEADER_TABLE_SIZE change applied when its ACK arrives.
    unacked: VecDeque<Option<u32>>,
    /// When the oldest unacknowledged SETTINGS was queued.
    settings_since: Option<u64>,

    peer_resets: WindowCounter,
    own_resets: WindowCounter,
    settings_frames: WindowCounter,
    pings: WindowCounter,
    /// A [`ping`](Connection::ping) has not been answered yet.
    asked: bool,
    priority_frames: WindowCounter,
    empty_frames: WindowCounter,
    unknown_frames: WindowCounter,
    /// How often the peer has gone against the protocol.
    glitches: u32,
    /// See [`Connection::forgive`].
    forgives: bool,
}

/// A recently reset stream, with the in-flight DATA budget tolerated when we reset it.
#[derive(Clone, Copy)]
struct Tombstone {
    id: u32,
    by_peer: bool,
    data_budget: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// The client preface is not complete yet (server side).
    Preface,
    /// The preface arrived; the first frame must be SETTINGS.
    FirstSettings,
    Running,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Shutdown {
    Running,
    /// Graceful GOAWAY(2^31-1) and PING sent; waiting for the PING ACK.
    GracefulPending,
    /// Final GOAWAY sent. Streams above `last` are refused.
    Graceful {
        last: u32,
    },
}

/// A header block being assembled across HEADERS and CONTINUATION frames.
struct Block {
    stream: u32,
    end_stream: bool,
    kind: Kind,
    buf: Vec<u8>,
    continuations: u32,
    /// Monotonic time in milliseconds when the opening HEADERS frame arrived.
    started_ms: u64,
}

/// What a completed header block means for its stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    /// A new request. The stream is created when the block completes.
    New,
    /// A response head, interim or final (client side).
    Response,
    /// Trailers on an existing stream.
    Trailers,
    /// A new stream we refuse with REFUSED_STREAM. `after_shutdown` is set for
    /// streams that arrive after our final GOAWAY; they count as our own resets.
    /// Streams over the concurrency limit are a glitch instead: the peer went
    /// beyond what we advertised.
    Refused { after_shutdown: bool },
    /// A block for a stream that was reset. It is decoded and dropped.
    Discard { by_peer: bool },
}

/// Connection-level failure inside the state machine.
type Step = Result<(), ConnError>;

impl Connection {
    /// The server side. Queues our SETTINGS and the connection WINDOW_UPDATE.
    /// Out-of-range values are clamped (see [`Settings`]).
    pub fn server(settings: Settings) -> Self {
        Self::new(Role::Server, settings)
    }

    /// The client side. Queues the preface, our SETTINGS and the connection WINDOW_UPDATE;
    /// requests may follow at once ([`Connection::open`]).
    pub fn client(settings: Settings) -> Self {
        Self::new(Role::Client, settings)
    }

    fn new(role: Role, mut settings: Settings) -> Self {
        clamp(&mut settings);
        let conn_window = settings.connection_window_size;
        let stream_window = settings.initial_window_size;
        // Until the peer acknowledges our initial SETTINGS, it uses RFC 9113's default 4096-byte
        // HPACK table, while a higher advertised limit may be adopted as soon as it arrives.
        let initial_table_limit = (settings.header_table_size as usize).max(DEFAULT_TABLE_SIZE);
        let mut decoder = Decoder::new(DEFAULT_TABLE_SIZE);
        decoder.set_table_size_limit(initial_table_limit);
        let mut conn = Self {
            role,
            decoder,
            decoder_limit: initial_table_limit,
            decode_limits: DecodeLimits {
                max_header_list_size: settings.max_header_list_size as usize,
                max_header_size: settings.max_header_list_size as usize,
                max_headers: settings.max_header_fields,
            },
            encoder: Encoder::new(DEFAULT_TABLE_SIZE),
            last_now: 0,
            phase: match role {
                Role::Server => Phase::Preface,
                Role::Client => Phase::FirstSettings,
            },
            shutdown: Shutdown::Running,
            closed: None,
            out: Vec::new(),
            out_start: 0,
            events: VecDeque::new(),
            streams: ByStream::default(),
            highest: 0,
            opened: 0,
            tombstones: VecDeque::new(),
            block: None,
            expect_table_update: false,
            recv_window: i64::from(conn_window),
            recv_credit: 0,
            conn_threshold: (conn_window / 2).max(1),
            stream_window: stream_window.max(DEFAULT_WINDOW),
            stream_threshold: (stream_window / 2).max(1),
            send_window: i64::from(DEFAULT_WINDOW),
            out_blocked: false,
            peer_initial_window: i64::from(DEFAULT_WINDOW),
            peer_max_frame: DEFAULT_MAX_FRAME_SIZE,
            peer_max_header_list: None,
            peer_max_streams: u32::MAX,
            peer_connect_protocol: false,
            peer_goaway: None,
            unacked: VecDeque::new(),
            settings_since: None,
            peer_resets: WindowCounter::default(),
            own_resets: WindowCounter::default(),
            settings_frames: WindowCounter::default(),
            pings: WindowCounter::default(),
            asked: false,
            priority_frames: WindowCounter::default(),
            empty_frames: WindowCounter::default(),
            unknown_frames: WindowCounter::default(),
            glitches: 0,
            forgives: false,
            cfg: settings,
        };
        let s = &conn.cfg;
        let streams = match role {
            Role::Server => (setting_id::MAX_CONCURRENT_STREAMS, s.max_concurrent_streams),
            Role::Client => (setting_id::ENABLE_PUSH, 0),
        };
        let mut values = vec![
            (setting_id::HEADER_TABLE_SIZE, s.header_table_size),
            streams,
            (setting_id::INITIAL_WINDOW_SIZE, s.initial_window_size),
            (setting_id::MAX_FRAME_SIZE, s.max_frame_size),
            (setting_id::MAX_HEADER_LIST_SIZE, s.max_header_list_size),
        ];
        if role == Role::Server && s.connect_protocol {
            values.push((setting_id::ENABLE_CONNECT_PROTOCOL, 1));
        }
        let mut start = Vec::new();
        if role == Role::Client {
            start.extend_from_slice(CLIENT_PREFACE);
        }
        encoded(frame::encode_settings(&mut start, &values));
        conn.push_out(&start);
        conn.unacked.push_back(None);
        let extra = conn_window - DEFAULT_WINDOW;
        if extra > 0 {
            conn.write_window_update(0, extra);
        }
        conn
    }

    /// Consumes the peer's bytes. Returns how many bytes of `input` were consumed.
    ///
    /// Unconsumed bytes (a partial frame, or input after backpressure) must be
    /// presented again in the next call, starting at the first unconsumed byte.
    /// `now_ms` is the caller's monotonic clock in milliseconds.
    pub fn feed(&mut self, input: &[u8], now_ms: u64) -> Result<usize, ConnError> {
        self.last_now = now_ms;
        self.arm_settings_timer();
        if let Some(code) = self.closed {
            return Err(ConnError {
                code,
                reason: "connection already closed",
            });
        }
        let mut pos = 0;
        if self.phase == Phase::Preface {
            match check_client_preface(input) {
                Err(_) => return Err(self.fail(ErrorCode::PROTOCOL_ERROR, "bad client preface")),
                Ok(None) => return Ok(0),
                Ok(Some(n)) => {
                    pos = n;
                    self.phase = Phase::FirstSettings;
                }
            }
        }
        while pos < input.len() {
            if self.events.len() >= self.cfg.max_pending_events
                || self.out_len() >= self.cfg.max_pending_output
            {
                break;
            }
            match frame::decode_frame(&input[pos..], self.cfg.max_frame_size) {
                Ok(None) => break,
                Ok(Some((f, used))) => {
                    self.dispatch(f)?;
                    pos += used;
                }
                Err(e) => match e.kind {
                    ErrorKind::Connection => {
                        return Err(self.fail(e.code, "malformed frame"));
                    }
                    ErrorKind::Stream(sid) => {
                        // Stream-level errors come only from complete frames no
                        // larger than our limit (the codec checks length first).
                        let len = frame_len(&input[pos..]);
                        if len > self.cfg.max_frame_size {
                            return Err(self.fail(ErrorCode::FRAME_SIZE_ERROR, "frame too large"));
                        }
                        if self.block.is_some() || self.phase == Phase::FirstSettings {
                            // Same rules as `dispatch`: nothing else may interleave.
                            return Err(self.fail(e.code, "malformed frame"));
                        }
                        if self.is_idle(sid) {
                            // Nothing may be sent on it either (RFC 9113 sections 5.1 and 6.4).
                            return Err(self.fail(e.code, "malformed frame on idle stream"));
                        }
                        self.stream_error(sid, e.code)?;
                        pos += frame::FRAME_HEADER_LEN + len as usize;
                    }
                },
            }
        }
        Ok(pos)
    }

    /// Returns the next event, if any.
    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// The application is done with `n` bytes of the body on `stream`: the peer may send as
    /// many more. Until then they count against the windows, so a stream whose bytes nobody
    /// takes stops by itself while the others go on. Call it for every byte of `Event::Data`,
    /// also when the stream is gone by then (its share of the connection window comes back).
    pub fn consumed(&mut self, stream: u32, n: usize) {
        self.release(Some(stream), u32::try_from(n).unwrap_or(u32::MAX));
    }

    /// Checks time-based rules: the SETTINGS ACK timeout. Closes the connection
    /// with SETTINGS_TIMEOUT when the peer has not ACKed in time.
    pub fn tick(&mut self, now_ms: u64) -> Result<(), ConnError> {
        self.last_now = now_ms;
        self.arm_settings_timer();
        if self.closed.is_some() {
            return Ok(());
        }
        if let Some(since) = self.settings_since
            && !self.unacked.is_empty()
            && now_ms.saturating_sub(since) >= self.cfg.abuse.settings_ack_timeout_ms
        {
            return Err(self.fail(ErrorCode::SETTINGS_TIMEOUT, "SETTINGS not acknowledged"));
        }
        Ok(())
    }

    /// From now on the glitches are only counted (`true`), and the threshold is that of the first one
    /// after that is over.
    pub fn forgive(&mut self, on: bool) {
        self.forgives = on;
    }

    /// How often the peer has gone against the protocol: with streams beyond the limit, with
    /// messages that had to be reset, and with what has ended the connection.
    pub fn glitches(&self) -> u32 {
        self.glitches
    }

    /// Starts the SETTINGS ACK clock at the first call that carries a time after
    /// a SETTINGS frame was queued. The clock is never started from a time the
    /// connection has not seen.
    fn arm_settings_timer(&mut self) {
        if self.settings_since.is_none() && !self.unacked.is_empty() {
            self.settings_since = Some(self.last_now);
        }
    }

    /// Bytes queued for the peer. Flush them, then call `consume_output`.
    pub fn pending_output(&self) -> &[u8] {
        &self.out[self.out_start..]
    }

    /// True when the queued output has reached its bound and `feed` holds input back until it
    /// drains.
    pub fn is_output_full(&self) -> bool {
        self.out_len() >= self.cfg.max_pending_output
    }

    /// Releases `n` bytes from the front of `pending_output`. `n` larger than the
    /// pending length is clamped. May queue `Writable` events for streams that waited for
    /// room in the output.
    pub fn consume_output(&mut self, n: usize) {
        self.out_start = self.out_start.saturating_add(n).min(self.out.len());
        if self.out_start == self.out.len() {
            self.out.clear();
            self.out_start = 0;
        } else if self.out_start >= COMPACT_AT {
            self.out.drain(..self.out_start);
            self.out_start = 0;
        }
        if self.out_blocked && self.out_len() <= self.cfg.max_pending_output / 2 {
            self.out_blocked = false;
            self.wake_blocked();
        }
    }

    /// True if some stream is waiting for a WINDOW_UPDATE, or for room in the output. The
    /// I/O layer times this out; the connection does not.
    pub fn is_stalled(&self) -> bool {
        self.streams.values().any(|s| s.send_blocked)
    }

    /// How many more streams [`Connection::open`] can open now.
    pub fn capacity(&self) -> usize {
        let usable = self.role == Role::Client
            && self.closed.is_none()
            && self.shutdown == Shutdown::Running
            && self.peer_goaway.is_none()
            && self.highest < MAX_STREAM_ID - 2;
        if !usable {
            return 0;
        }
        (self.streams_limit() as usize).saturating_sub(self.streams.len())
    }

    /// How many streams a client may have open at a time, by its own limit and the server's.
    pub fn streams_limit(&self) -> u32 {
        self.cfg.max_concurrent_streams.min(self.peer_max_streams)
    }

    /// True once the connection has failed or sent a final GOAWAY.
    pub fn is_closed(&self) -> bool {
        self.closed.is_some()
    }

    /// Streams in the table (open or half-closed).
    pub fn open_streams(&self) -> usize {
        self.streams.len()
    }

    /// Events waiting for `poll_event`.
    pub fn pending_events(&self) -> usize {
        self.events.len()
    }

    /// Bytes of the header block being assembled across CONTINUATION frames.
    pub fn buffered_header_bytes(&self) -> usize {
        self.block.as_ref().map_or(0, |b| b.buf.len())
    }

    /// When the open header block began, in monotonic milliseconds, if a CONTINUATION is awaited.
    pub fn incomplete_head_since(&self) -> Option<u64> {
        self.block.as_ref().map(|b| b.started_ms)
    }
}

/// Clamps configured values into their protocol ranges.
fn clamp(s: &mut Settings) {
    s.max_concurrent_streams = s.max_concurrent_streams.max(1);
    s.initial_window_size = s.initial_window_size.clamp(1, MAX_WINDOW_SIZE);
    s.connection_window_size = s
        .connection_window_size
        .clamp(DEFAULT_WINDOW, MAX_WINDOW_SIZE);
    s.max_frame_size = s
        .max_frame_size
        .clamp(DEFAULT_MAX_FRAME_SIZE, MAX_FRAME_SIZE_LIMIT);
    s.max_header_list_size = s.max_header_list_size.max(1);
    s.header_table_size = s.header_table_size.min(MAX_TABLE_SIZE);
    s.max_header_block_bytes = s.max_header_block_bytes.max(1);
    s.max_header_fields = s.max_header_fields.max(1);
    s.max_pending_events = s.max_pending_events.max(1);
    s.max_pending_output = s.max_pending_output.max(1);
    s.abuse = AbuseLimits {
        window_ms: s.abuse.window_ms.max(1),
        ..s.abuse.clone()
    };
}

/// Length field of the frame header at the front of `buf`. The caller has
/// already seen a decoder error for this frame, so the header is present.
fn frame_len(buf: &[u8]) -> u32 {
    buf.first_chunk::<{ frame::FRAME_HEADER_LEN }>()
        .map_or(0, |h| frame::FrameHeader::parse(h).length)
}
