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

use std::collections::{HashMap, VecDeque};

use uniproxy_h2::ErrorCode;
use uniproxy_h2::error::ErrorKind;
use uniproxy_h2::frame::{
    self, DEFAULT_MAX_FRAME_SIZE, EncodeError, Frame, MAX_FRAME_SIZE_LIMIT, MAX_WINDOW_SIZE,
    setting_id,
};
use uniproxy_h2::headers::{MessageKind, validate_fields};
use uniproxy_h2::hpack::{DecodeLimits, Decoder, Encoder, Indexing};
use uniproxy_h2::preface::check_client_preface;

use crate::config::{AbuseLimits, ServerSettings};
use crate::error::{ConnError, SendError};
use crate::event::{Event, HeaderField};
use crate::limits::WindowCounter;
use crate::stream::{State, Stream};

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
/// Payload of the PING that ends a graceful shutdown.
const GRACEFUL_OPAQUE: [u8; 8] = *b"uniproxy";
/// Queued events and output are compacted once this many bytes were consumed.
const COMPACT_AT: usize = 64 * 1024;

/// Server side of one HTTP/2 connection. See the crate documentation.
pub struct Connection {
    cfg: ServerSettings,
    last_now: u64,
    phase: Phase,
    shutdown: Shutdown,
    closed: Option<ErrorCode>,

    out: Vec<u8>,
    out_start: usize,
    events: VecDeque<Queued>,

    streams: HashMap<u32, Stream>,
    /// Highest client stream id seen. Ids above it are idle.
    highest: u32,
    tombstones: VecDeque<u32>,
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
    stream_threshold: u32,
    /// Connection send window: the peer's receive window for our DATA.
    send_window: i64,
    peer_initial_window: i64,
    peer_max_frame: u32,
    peer_max_header_list: Option<u32>,

    /// Our SETTINGS waiting for an ACK, oldest first. `Some(size)` is a
    /// HEADER_TABLE_SIZE change applied when its ACK arrives.
    unacked: VecDeque<Option<u32>>,
    /// When the oldest unacknowledged SETTINGS was queued.
    settings_since: Option<u64>,

    peer_resets: WindowCounter,
    own_resets: WindowCounter,
    settings_frames: WindowCounter,
    pings: WindowCounter,
    priority_frames: WindowCounter,
    empty_frames: WindowCounter,
    glitches: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// The client preface is not complete yet.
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
}

/// What a completed header block means for its stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    /// A new request. The stream is created when the block completes.
    New,
    /// Trailers on an existing stream.
    Trailers,
    /// A new stream we refuse with REFUSED_STREAM. `after_shutdown` is set for
    /// streams that arrive after our final GOAWAY; they count as our own resets.
    /// Streams over the concurrency limit are a glitch instead: the peer went
    /// beyond what we advertised.
    Refused { after_shutdown: bool },
    /// A block for a tombstoned stream. It is decoded and dropped.
    Discard,
}

enum Queued {
    Event(Event),
    /// Body bytes. The window credit is returned when the application takes them.
    Data {
        stream: u32,
        data: Vec<u8>,
        end_stream: bool,
        credit: u32,
    },
}

/// Connection-level failure inside the state machine.
type Step = Result<(), ConnError>;

impl Connection {
    /// Creates a connection and queues the server SETTINGS and the connection
    /// WINDOW_UPDATE. Out-of-range values are clamped (see [`ServerSettings`]).
    pub fn new(mut settings: ServerSettings) -> Self {
        clamp(&mut settings);
        let conn_window = settings.connection_window_size;
        let stream_window = settings.initial_window_size;
        let mut conn = Self {
            decoder: Decoder::new(settings.header_table_size as usize),
            decoder_limit: settings.header_table_size as usize,
            decode_limits: DecodeLimits {
                max_header_list_size: settings.max_header_list_size as usize,
                max_header_size: settings.max_header_list_size as usize,
                max_headers: settings.max_header_fields,
            },
            encoder: Encoder::new(DEFAULT_TABLE_SIZE),
            last_now: 0,
            phase: Phase::Preface,
            shutdown: Shutdown::Running,
            closed: None,
            out: Vec::new(),
            out_start: 0,
            events: VecDeque::new(),
            streams: HashMap::new(),
            highest: 0,
            tombstones: VecDeque::new(),
            block: None,
            expect_table_update: false,
            recv_window: i64::from(conn_window),
            recv_credit: 0,
            conn_threshold: (conn_window / 2).max(1),
            stream_threshold: (stream_window / 2).max(1),
            send_window: i64::from(DEFAULT_WINDOW),
            peer_initial_window: i64::from(DEFAULT_WINDOW),
            peer_max_frame: DEFAULT_MAX_FRAME_SIZE,
            peer_max_header_list: None,
            unacked: VecDeque::new(),
            settings_since: None,
            peer_resets: WindowCounter::default(),
            own_resets: WindowCounter::default(),
            settings_frames: WindowCounter::default(),
            pings: WindowCounter::default(),
            priority_frames: WindowCounter::default(),
            empty_frames: WindowCounter::default(),
            glitches: 0,
            cfg: settings,
        };
        let s = &conn.cfg;
        let values = [
            (setting_id::HEADER_TABLE_SIZE, s.header_table_size),
            (setting_id::MAX_CONCURRENT_STREAMS, s.max_concurrent_streams),
            (setting_id::INITIAL_WINDOW_SIZE, s.initial_window_size),
            (setting_id::MAX_FRAME_SIZE, s.max_frame_size),
            (setting_id::MAX_HEADER_LIST_SIZE, s.max_header_list_size),
        ];
        let mut settings_frame = Vec::new();
        encoded(frame::encode_settings(&mut settings_frame, &values));
        conn.push_out(&settings_frame);
        conn.unacked.push_back(None);
        let extra = conn_window - DEFAULT_WINDOW;
        if extra > 0 {
            conn.write_window_update(0, extra);
        }
        conn
    }

    /// Consumes client bytes. Returns how many bytes of `input` were consumed.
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
                        self.stream_error(sid, e.code)?;
                        pos += frame::FRAME_HEADER_LEN + len as usize;
                    }
                },
            }
        }
        Ok(pos)
    }

    /// Returns the next event, if any. Taking body bytes also returns their
    /// window credit to the peer as WINDOW_UPDATE frames.
    pub fn poll_event(&mut self) -> Option<Event> {
        match self.events.pop_front()? {
            Queued::Event(e) => Some(e),
            Queued::Data {
                stream,
                data,
                end_stream,
                credit,
            } => {
                self.release(Some(stream), credit);
                Some(Event::Data {
                    stream,
                    data,
                    end_stream,
                })
            }
        }
    }

    /// Queues HEADERS (and CONTINUATION if needed) for a response or for
    /// trailers. The fields are validated (RFC 9113 8.2 and 8.3) and encoded
    /// with the peer's HPACK table. The first call on a stream is the response;
    /// later calls are trailers and must set `end_stream`.
    pub fn send_headers(
        &mut self,
        stream: u32,
        fields: &[(&[u8], &[u8])],
        end_stream: bool,
    ) -> Result<(), SendError> {
        if self.closed.is_some() {
            return Err(SendError::Closed);
        }
        let st = self.streams.get(&stream).ok_or(SendError::StreamNotOpen)?;
        if st.state == State::HalfClosedLocal {
            return Err(SendError::StreamNotOpen);
        }
        let trailers = st.response_sent;
        if trailers && !end_stream {
            return Err(SendError::TrailersMustEndStream);
        }
        let kind = if trailers {
            MessageKind::Trailers
        } else {
            MessageKind::Response
        };
        validate_fields(stream, kind, fields.iter().copied())
            .map_err(|_| SendError::InvalidFields)?;
        if let Some(max) = self.peer_max_header_list {
            let size: usize = fields
                .iter()
                .map(|(n, v)| n.len() + v.len() + uniproxy_h2::hpack::ENTRY_OVERHEAD)
                .sum();
            if size > max as usize {
                return Err(SendError::HeaderListTooLarge);
            }
        }

        let mut block = Vec::new();
        self.encoder.encode(
            fields.iter().map(|&(n, v)| (n, v, indexing_for(n))),
            &mut block,
        );
        let max = self.peer_max_frame as usize;
        let mut first = true;
        // An empty block (empty trailers) still needs one HEADERS frame.
        let chunks: Vec<&[u8]> = if block.is_empty() {
            vec![&block[..]]
        } else {
            block.chunks(max).collect()
        };
        let last_index = chunks.len() - 1;
        for (i, part) in chunks.iter().enumerate() {
            let end_headers = i == last_index;
            if first {
                encoded(frame::encode_headers(
                    &mut self.out,
                    stream,
                    end_stream,
                    end_headers,
                    None,
                    part,
                ));
                first = false;
            } else {
                encoded(frame::encode_continuation(
                    &mut self.out,
                    stream,
                    end_headers,
                    part,
                ));
            }
        }
        if let Some(st) = self.streams.get_mut(&stream) {
            st.response_sent = true;
        }
        if end_stream {
            self.end_server_side(stream);
        }
        Ok(())
    }

    /// Queues as much of `data` as the flow-control windows allow. Returns the
    /// number of bytes accepted. END_STREAM is set only when all of `data` was
    /// accepted. A short write marks the stream blocked; `Writable` follows the
    /// WINDOW_UPDATE that reopens it.
    pub fn send_data(
        &mut self,
        stream: u32,
        data: &[u8],
        end_stream: bool,
    ) -> Result<usize, SendError> {
        if self.closed.is_some() {
            return Err(SendError::Closed);
        }
        let st = self.streams.get(&stream).ok_or(SendError::StreamNotOpen)?;
        if st.state == State::HalfClosedLocal {
            return Err(SendError::StreamNotOpen);
        }
        if !st.response_sent {
            return Err(SendError::HeadersNotSent);
        }
        let window = st.send_window.min(self.send_window).max(0);
        let allowed = (data.len() as i64).min(window) as usize;
        let max = self.peer_max_frame as usize;
        let complete = allowed == data.len();

        if data.is_empty() {
            if end_stream {
                encoded(frame::encode_data(&mut self.out, stream, true, &[]));
            }
        } else {
            let mut off = 0;
            while off < allowed {
                let n = (allowed - off).min(max);
                let last = complete && end_stream && off + n == allowed;
                encoded(frame::encode_data(
                    &mut self.out,
                    stream,
                    last,
                    &data[off..off + n],
                ));
                off += n;
            }
        }

        self.send_window -= allowed as i64;
        if let Some(st) = self.streams.get_mut(&stream) {
            st.send_window -= allowed as i64;
            if !data.is_empty() {
                st.send_blocked = !complete;
            }
        }
        if complete && end_stream {
            self.end_server_side(stream);
        }
        Ok(allowed)
    }

    /// Queues RST_STREAM and closes the stream. Unknown or finished streams are a
    /// no-op. Resets sent here are not counted as own resets: the application
    /// chose them.
    pub fn send_reset(&mut self, stream: u32, code: ErrorCode) -> Result<(), SendError> {
        if self.closed.is_some() {
            return Err(SendError::Closed);
        }
        if self.streams.remove(&stream).is_some() {
            self.tombstone(stream);
            self.write_rst(stream, code);
        }
        Ok(())
    }

    /// Starts shutdown. NO_ERROR is graceful: GOAWAY(2^31-1), a PING, and after
    /// the PING ACK the final GOAWAY with the last processed stream id, so
    /// in-flight streams finish. Any other code closes the connection at once.
    pub fn go_away(&mut self, code: ErrorCode) {
        if self.closed.is_some() {
            return;
        }
        if code == ErrorCode::NO_ERROR {
            if self.shutdown == Shutdown::Running {
                self.write_goaway(MAX_STREAM_ID, ErrorCode::NO_ERROR);
                encoded(frame::encode_ping(&mut self.out, false, GRACEFUL_OPAQUE));
                self.shutdown = Shutdown::GracefulPending;
            }
        } else {
            let last = self.goaway_last();
            self.write_goaway(last, code);
            self.closed = Some(code);
            self.block = None;
        }
    }

    /// Lowers or raises SETTINGS_HEADER_TABLE_SIZE. The change takes effect when
    /// the peer ACKs it. A decrease obliges the peer to start its next header
    /// block with a dynamic table size update (RFC 7541 section 4.2). Values are
    /// capped at 1 MiB.
    pub fn set_header_table_size(&mut self, size: u32) -> Result<(), SendError> {
        if self.closed.is_some() {
            return Err(SendError::Closed);
        }
        let size = size.min(MAX_TABLE_SIZE);
        let mut f = Vec::new();
        encoded(frame::encode_settings(
            &mut f,
            &[(setting_id::HEADER_TABLE_SIZE, size)],
        ));
        self.push_out(&f);
        self.unacked.push_back(Some(size));
        Ok(())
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

    /// Releases `n` bytes from the front of `pending_output`. `n` larger than the
    /// pending length is clamped.
    pub fn consume_output(&mut self, n: usize) {
        self.out_start = (self.out_start + n).min(self.out.len());
        if self.out_start == self.out.len() {
            self.out.clear();
            self.out_start = 0;
        } else if self.out_start >= COMPACT_AT {
            self.out.drain(..self.out_start);
            self.out_start = 0;
        }
    }

    /// True if some stream is waiting for a WINDOW_UPDATE. The I/O layer times
    /// this out; the connection does not.
    pub fn is_stalled(&self) -> bool {
        self.streams.values().any(|s| s.send_blocked)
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

    // ----- frame dispatch -------------------------------------------------

    fn dispatch(&mut self, f: Frame<'_>) -> Step {
        if self.block.is_some() && !matches!(f, Frame::Continuation { .. }) {
            return Err(self.fail(ErrorCode::PROTOCOL_ERROR, "frame inside a header block"));
        }
        if self.phase == Phase::FirstSettings && !matches!(f, Frame::Settings { ack: false, .. }) {
            return Err(self.fail(ErrorCode::PROTOCOL_ERROR, "first frame must be SETTINGS"));
        }
        match f {
            Frame::Data {
                stream_id,
                end_stream,
                data,
                flow_len,
            } => self.on_data(stream_id, end_stream, data, flow_len),
            Frame::Headers {
                stream_id,
                end_stream,
                end_headers,
                priority,
                block,
            } => {
                if priority.is_some() {
                    self.count_priority()?;
                }
                if block.is_empty() && !end_stream {
                    self.count_empty()?;
                }
                self.start_block(stream_id, end_stream, block, end_headers)
            }
            Frame::Continuation {
                stream_id,
                end_headers,
                block,
            } => self.on_continuation(stream_id, end_headers, block),
            Frame::Priority { .. } => self.count_priority(),
            Frame::RstStream { stream_id, code } => self.on_rst(stream_id, code),
            Frame::Settings { ack, settings } => {
                if ack {
                    self.on_settings_ack()
                } else {
                    self.on_settings(settings)
                }
            }
            Frame::PushPromise { .. } => {
                Err(self.fail(ErrorCode::PROTOCOL_ERROR, "PUSH_PROMISE from a client"))
            }
            Frame::Ping { ack, opaque } => self.on_ping(ack, opaque),
            Frame::GoAway {
                last_stream_id,
                code,
                ..
            } => {
                self.events.push_back(Queued::Event(Event::GoAway {
                    last_stream_id,
                    code,
                }));
                Ok(())
            }
            Frame::WindowUpdate {
                stream_id,
                increment,
            } => self.on_window_update(stream_id, increment),
            Frame::Unknown { .. } => Ok(()),
        }
    }

    fn on_settings(&mut self, settings: frame::Settings<'_>) -> Step {
        self.phase = Phase::Running;
        if self
            .settings_frames
            .hit(self.last_now, self.cfg.abuse.window_ms)
            > self.cfg.abuse.settings_per_window
        {
            return Err(self.fail(ErrorCode::ENHANCE_YOUR_CALM, "SETTINGS flood"));
        }
        for (id, value) in settings.iter() {
            match id {
                setting_id::HEADER_TABLE_SIZE => {
                    self.encoder.set_table_size_limit(value as usize);
                }
                setting_id::INITIAL_WINDOW_SIZE => {
                    let delta = i64::from(value) - self.peer_initial_window;
                    self.peer_initial_window = i64::from(value);
                    let mut overflow = false;
                    for st in self.streams.values_mut() {
                        st.send_window += delta;
                        overflow |= st.send_window > i64::from(MAX_WINDOW_SIZE);
                    }
                    if overflow {
                        return Err(self.fail(
                            ErrorCode::FLOW_CONTROL_ERROR,
                            "initial window change overflows a stream window",
                        ));
                    }
                    self.wake_blocked();
                }
                setting_id::MAX_FRAME_SIZE => self.peer_max_frame = value,
                setting_id::MAX_HEADER_LIST_SIZE => self.peer_max_header_list = Some(value),
                _ => {}
            }
        }
        let mut f = Vec::new();
        encoded(frame::encode_settings_ack(&mut f));
        self.push_out(&f);
        Ok(())
    }

    fn on_settings_ack(&mut self) -> Step {
        let Some(entry) = self.unacked.pop_front() else {
            return Err(self.fail(ErrorCode::PROTOCOL_ERROR, "SETTINGS ACK without SETTINGS"));
        };
        if let Some(size) = entry {
            let size = size as usize;
            if size < self.decoder_limit {
                self.expect_table_update = true;
            }
            self.decoder_limit = size;
            self.decoder.set_table_size_limit(size);
        }
        self.settings_since = if self.unacked.is_empty() {
            None
        } else {
            Some(self.last_now)
        };
        Ok(())
    }

    fn on_ping(&mut self, ack: bool, opaque: [u8; 8]) -> Step {
        if ack {
            if opaque == GRACEFUL_OPAQUE && self.shutdown == Shutdown::GracefulPending {
                self.shutdown = Shutdown::Graceful { last: self.highest };
                self.write_goaway(self.highest, ErrorCode::NO_ERROR);
            }
            return Ok(());
        }
        if self.pings.hit(self.last_now, self.cfg.abuse.window_ms) > self.cfg.abuse.pings_per_window
        {
            return Err(self.fail(ErrorCode::ENHANCE_YOUR_CALM, "PING flood"));
        }
        encoded(frame::encode_ping(&mut self.out, true, opaque));
        Ok(())
    }

    fn on_window_update(&mut self, sid: u32, increment: u32) -> Step {
        if sid == 0 {
            self.send_window += i64::from(increment);
            if self.send_window > i64::from(MAX_WINDOW_SIZE) {
                return Err(self.fail(ErrorCode::FLOW_CONTROL_ERROR, "connection window overflow"));
            }
            self.wake_blocked();
            return Ok(());
        }
        if let Some(st) = self.streams.get_mut(&sid) {
            st.send_window += i64::from(increment);
            if st.send_window > i64::from(MAX_WINDOW_SIZE) {
                return self.stream_error(sid, ErrorCode::FLOW_CONTROL_ERROR);
            }
            self.wake_stream(sid);
            return Ok(());
        }
        if sid > self.highest {
            return Err(self.fail(ErrorCode::PROTOCOL_ERROR, "WINDOW_UPDATE on idle stream"));
        }
        if self.is_tombstone(sid) {
            return Ok(());
        }
        self.glitch()
    }

    fn on_rst(&mut self, sid: u32, code: ErrorCode) -> Step {
        if self
            .peer_resets
            .hit(self.last_now, self.cfg.abuse.window_ms)
            > self.cfg.abuse.peer_resets_per_window
        {
            return Err(self.fail(ErrorCode::ENHANCE_YOUR_CALM, "RST_STREAM flood"));
        }
        if self.streams.remove(&sid).is_some() {
            self.tombstone(sid);
            self.events.push_back(Queued::Event(Event::Reset {
                stream: sid,
                code,
                by_peer: true,
            }));
            return Ok(());
        }
        if sid > self.highest {
            return Err(self.fail(ErrorCode::PROTOCOL_ERROR, "RST_STREAM on idle stream"));
        }
        if self.is_tombstone(sid) {
            return Ok(());
        }
        self.glitch()
    }

    fn on_data(&mut self, sid: u32, end_stream: bool, data: &[u8], flow_len: u32) -> Step {
        let flow = i64::from(flow_len);
        self.recv_window -= flow;
        if self.recv_window < 0 {
            return Err(self.fail(ErrorCode::FLOW_CONTROL_ERROR, "connection window exceeded"));
        }
        if data.is_empty() && !end_stream {
            self.count_empty()?;
        }
        let state = match self.streams.get(&sid) {
            Some(st) => st.state,
            None => {
                if sid > self.highest {
                    return Err(self.fail(ErrorCode::PROTOCOL_ERROR, "DATA on idle stream"));
                }
                // Closed or reset: the bytes are discarded, their credit returned.
                self.release(None, flow_len);
                if self.is_tombstone(sid) {
                    return Ok(());
                }
                return Err(self.fail(ErrorCode::STREAM_CLOSED, "DATA after END_STREAM"));
            }
        };
        if state == State::HalfClosedRemote {
            self.release(None, flow_len);
            return self.stream_error(sid, ErrorCode::STREAM_CLOSED);
        }

        let st = self.streams.get_mut(&sid).expect("checked above");
        st.recv_window -= flow;
        let window_ok = st.recv_window >= 0;
        st.received += data.len() as u64;
        let length_ok = match st.content_length {
            Some(n) => st.received <= n && (!end_stream || st.received == n),
            None => true,
        };
        if !window_ok || !length_ok {
            self.release(None, flow_len);
            let code = ErrorCode::PROTOCOL_ERROR;
            let code = if window_ok {
                code
            } else {
                ErrorCode::FLOW_CONTROL_ERROR
            };
            return self.stream_error(sid, code);
        }

        // Padding is consumed now; the data itself is returned when taken.
        let padding = flow_len - data.len() as u32;
        self.release(Some(sid), padding);
        self.events.push_back(Queued::Data {
            stream: sid,
            data: data.to_vec(),
            end_stream,
            credit: data.len() as u32,
        });
        if end_stream {
            self.end_client_side(sid);
        }
        Ok(())
    }

    // ----- header blocks -----------------------------------------------------

    fn start_block(&mut self, sid: u32, end_stream: bool, block: &[u8], end_headers: bool) -> Step {
        if sid.is_multiple_of(2) {
            return Err(self.fail(
                ErrorCode::PROTOCOL_ERROR,
                "even (server-initiated) stream id",
            ));
        }
        let kind = if self.streams.contains_key(&sid) {
            Kind::Trailers
        } else if sid <= self.highest {
            if self.is_tombstone(sid) {
                Kind::Discard
            } else {
                return Err(self.fail(ErrorCode::PROTOCOL_ERROR, "unexpected stream id"));
            }
        } else {
            self.highest = sid;
            match self.shutdown {
                Shutdown::Graceful { last } if sid > last => Kind::Refused {
                    after_shutdown: true,
                },
                _ if self.streams.len() >= self.cfg.max_concurrent_streams as usize => {
                    Kind::Refused {
                        after_shutdown: false,
                    }
                }
                _ => Kind::New,
            }
        };
        if block.len() > self.cfg.max_header_block_bytes {
            return Err(self.fail(ErrorCode::ENHANCE_YOUR_CALM, "header block too large"));
        }
        let blk = Block {
            stream: sid,
            end_stream,
            kind,
            buf: block.to_vec(),
            continuations: 0,
        };
        if end_headers {
            self.finish_block(blk)
        } else {
            self.block = Some(blk);
            Ok(())
        }
    }

    fn on_continuation(&mut self, sid: u32, end_headers: bool, block: &[u8]) -> Step {
        let max = self.cfg.abuse.max_continuation_frames;
        let cap = self.cfg.max_header_block_bytes;
        let Some(open) = self.block.as_ref() else {
            return Err(self.fail(ErrorCode::PROTOCOL_ERROR, "CONTINUATION without HEADERS"));
        };
        if open.stream != sid {
            return Err(self.fail(ErrorCode::PROTOCOL_ERROR, "CONTINUATION for another stream"));
        }
        if open.continuations >= max {
            return Err(self.fail(ErrorCode::ENHANCE_YOUR_CALM, "too many CONTINUATION frames"));
        }
        if open.buf.len() + block.len() > cap {
            return Err(self.fail(ErrorCode::ENHANCE_YOUR_CALM, "header block too large"));
        }
        if block.is_empty() {
            self.count_empty()?;
        }
        let open = self.block.as_mut().expect("checked above");
        open.continuations += 1;
        open.buf.extend_from_slice(block);
        if end_headers {
            let done = self.block.take().expect("checked above");
            self.finish_block(done)
        } else {
            Ok(())
        }
    }

    /// Decodes a complete block (always, for HPACK), then acts on its kind.
    fn finish_block(&mut self, blk: Block) -> Step {
        if self.expect_table_update {
            // RFC 7541 4.2: the first block after the change starts with an update.
            let is_update = blk.buf.first().is_some_and(|&b| b & 0xe0 == 0x20);
            if !is_update {
                return Err(self.fail(
                    ErrorCode::COMPRESSION_ERROR,
                    "missing dynamic table size update",
                ));
            }
            self.expect_table_update = false;
        }
        let mut fields: Vec<HeaderField> = Vec::new();
        let limits = self.decode_limits;
        if self
            .decoder
            .decode(&blk.buf, &limits, &mut |n, v, _| {
                fields.push((n.to_vec(), v.to_vec()))
            })
            .is_err()
        {
            return Err(self.fail(ErrorCode::COMPRESSION_ERROR, "HPACK decoding failed"));
        }
        match blk.kind {
            Kind::Discard => Ok(()),
            Kind::Refused { after_shutdown } => self.refuse(blk.stream, after_shutdown),
            Kind::Trailers => self.on_trailers(blk.stream, blk.end_stream, fields),
            Kind::New => self.on_request(blk.stream, blk.end_stream, fields),
        }
    }

    fn on_request(&mut self, sid: u32, end_stream: bool, fields: Vec<HeaderField>) -> Step {
        let is_connect = fields
            .iter()
            .any(|(n, v)| n.as_slice() == b":method" && v.as_slice() == b"CONNECT");
        let kind = if is_connect {
            MessageKind::ConnectRequest
        } else {
            MessageKind::Request
        };
        let pairs = fields.iter().map(|(n, v)| (n.as_slice(), v.as_slice()));
        if let Err(e) = validate_fields(sid, kind, pairs) {
            return self.stream_error(sid, e.code);
        }
        let Ok(content_length) = content_length(&fields) else {
            return self.stream_error(sid, ErrorCode::PROTOCOL_ERROR);
        };
        if end_stream && content_length.is_some_and(|n| n != 0) {
            return self.stream_error(sid, ErrorCode::PROTOCOL_ERROR);
        }
        let mut st = Stream::new(self.cfg.initial_window_size, self.peer_initial_window);
        st.state = if end_stream {
            State::HalfClosedRemote
        } else {
            State::Open
        };
        st.content_length = content_length;
        self.streams.insert(sid, st);
        self.events.push_back(Queued::Event(Event::Request {
            stream: sid,
            headers: fields,
            end_stream,
        }));
        Ok(())
    }

    fn on_trailers(&mut self, sid: u32, end_stream: bool, fields: Vec<HeaderField>) -> Step {
        let Some(st) = self.streams.get(&sid) else {
            return self.stream_error(sid, ErrorCode::STREAM_CLOSED);
        };
        let (state, content_length, received) = (st.state, st.content_length, st.received);
        if state == State::HalfClosedRemote {
            return self.stream_error(sid, ErrorCode::STREAM_CLOSED);
        }
        if !end_stream {
            return self.stream_error(sid, ErrorCode::PROTOCOL_ERROR);
        }
        let pairs = fields.iter().map(|(n, v)| (n.as_slice(), v.as_slice()));
        if let Err(e) = validate_fields(sid, MessageKind::Trailers, pairs) {
            return self.stream_error(sid, e.code);
        }
        if content_length.is_some_and(|n| n != received) {
            return self.stream_error(sid, ErrorCode::PROTOCOL_ERROR);
        }
        self.events.push_back(Queued::Event(Event::Trailers {
            stream: sid,
            headers: fields,
        }));
        self.end_client_side(sid);
        Ok(())
    }

    // ----- stream state and errors --------------------------------------------

    /// The peer will send no more on `sid`. A stream both sides have finished
    /// leaves the table; no tombstone is needed for a normal close.
    fn end_client_side(&mut self, sid: u32) {
        let Some(state) = self.streams.get(&sid).map(|st| st.state) else {
            return;
        };
        match state {
            State::Open => self.set_state(sid, State::HalfClosedRemote),
            State::HalfClosedLocal => {
                self.streams.remove(&sid);
            }
            State::HalfClosedRemote => {}
        }
    }

    /// We will send no more on `sid`.
    fn end_server_side(&mut self, sid: u32) {
        let Some(state) = self.streams.get(&sid).map(|st| st.state) else {
            return;
        };
        match state {
            State::Open => self.set_state(sid, State::HalfClosedLocal),
            State::HalfClosedRemote => {
                self.streams.remove(&sid);
            }
            State::HalfClosedLocal => {}
        }
    }

    fn set_state(&mut self, sid: u32, state: State) {
        if let Some(st) = self.streams.get_mut(&sid) {
            st.state = state;
        }
    }

    /// Resets a stream because of an error we detected. The stream gets a
    /// tombstone, and the reset counts toward the own-reset limit.
    fn stream_error(&mut self, sid: u32, code: ErrorCode) -> Step {
        let existed = self.streams.remove(&sid).is_some();
        self.tombstone(sid);
        self.write_rst(sid, code);
        if existed {
            self.events.push_back(Queued::Event(Event::Reset {
                stream: sid,
                code,
                by_peer: false,
            }));
        }
        if self.own_resets.hit(self.last_now, self.cfg.abuse.window_ms)
            > self.cfg.abuse.own_resets_per_window
        {
            return Err(self.fail(ErrorCode::ENHANCE_YOUR_CALM, "too many resets from errors"));
        }
        Ok(())
    }

    fn refuse(&mut self, sid: u32, after_shutdown: bool) -> Step {
        self.tombstone(sid);
        self.write_rst(sid, ErrorCode::REFUSED_STREAM);
        if !after_shutdown {
            return self.glitch();
        }
        if self.own_resets.hit(self.last_now, self.cfg.abuse.window_ms)
            > self.cfg.abuse.own_resets_per_window
        {
            return Err(self.fail(
                ErrorCode::ENHANCE_YOUR_CALM,
                "too many streams after GOAWAY",
            ));
        }
        Ok(())
    }

    fn is_tombstone(&self, sid: u32) -> bool {
        self.tombstones.contains(&sid)
    }

    fn tombstone(&mut self, sid: u32) {
        if self.tombstones.len() == TOMBSTONES {
            self.tombstones.pop_front();
        }
        self.tombstones.push_back(sid);
    }

    /// Counts an unexpected but tolerated event. At 3/4 of the threshold the
    /// connection sends a graceful GOAWAY and refuses new streams. At the
    /// threshold it closes.
    fn glitch(&mut self) -> Step {
        self.glitches = self.glitches.saturating_add(1);
        let threshold = u64::from(self.cfg.abuse.glitches_threshold);
        if u64::from(self.glitches) >= threshold {
            return Err(self.fail(ErrorCode::ENHANCE_YOUR_CALM, "glitch threshold reached"));
        }
        if u64::from(self.glitches) * 4 >= threshold * 3 && self.shutdown == Shutdown::Running {
            self.shutdown = Shutdown::Graceful { last: self.highest };
            self.write_goaway(self.highest, ErrorCode::NO_ERROR);
        }
        Ok(())
    }

    fn count_empty(&mut self) -> Step {
        if self
            .empty_frames
            .hit(self.last_now, self.cfg.abuse.window_ms)
            > self.cfg.abuse.empty_frames_per_window
        {
            return Err(self.fail(ErrorCode::ENHANCE_YOUR_CALM, "empty frame flood"));
        }
        Ok(())
    }

    fn count_priority(&mut self) -> Step {
        if self
            .priority_frames
            .hit(self.last_now, self.cfg.abuse.window_ms)
            > self.cfg.abuse.priority_per_window
        {
            return Err(self.fail(ErrorCode::ENHANCE_YOUR_CALM, "PRIORITY flood"));
        }
        Ok(())
    }

    /// The last-stream-id for a GOAWAY that is not the first one. After a
    /// graceful shutdown it must not grow past the id already announced.
    fn goaway_last(&self) -> u32 {
        match self.shutdown {
            Shutdown::Graceful { last } => last,
            Shutdown::Running | Shutdown::GracefulPending => self.highest,
        }
    }

    /// Closes the connection with `code`: one GOAWAY, then nothing more is sent.
    fn fail(&mut self, code: ErrorCode, reason: &'static str) -> ConnError {
        if self.closed.is_none() {
            let last = self.goaway_last();
            self.write_goaway(last, code);
            self.closed = Some(code);
            self.block = None;
        }
        ConnError { code, reason }
    }

    // ----- flow control -----------------------------------------------------

    /// Returns `n` bytes of receive credit. A WINDOW_UPDATE goes out once the
    /// credit reaches half the window, on the connection and on the stream.
    fn release(&mut self, stream: Option<u32>, n: u32) {
        if n == 0 || self.closed.is_some() {
            return;
        }
        self.recv_credit = self.recv_credit.saturating_add(n);
        if self.recv_credit >= self.conn_threshold {
            let inc = std::mem::take(&mut self.recv_credit);
            self.recv_window += i64::from(inc);
            self.write_window_update(0, inc);
        }
        if let Some(sid) = stream
            && let Some(st) = self.streams.get_mut(&sid)
        {
            st.recv_credit = st.recv_credit.saturating_add(n);
            if st.recv_credit >= self.stream_threshold {
                let inc = std::mem::take(&mut st.recv_credit);
                st.recv_window += i64::from(inc);
                self.write_window_update(sid, inc);
            }
        }
    }

    /// Marks streams that are both blocked and writable, and emits `Writable`.
    fn wake_blocked(&mut self) {
        if self.send_window <= 0 {
            return;
        }
        let mut woken: Vec<u32> = self
            .streams
            .iter_mut()
            .filter_map(|(sid, st)| {
                (st.send_blocked && st.send_window > 0).then(|| {
                    st.send_blocked = false;
                    *sid
                })
            })
            .collect();
        woken.sort_unstable();
        for stream in woken {
            self.events
                .push_back(Queued::Event(Event::Writable { stream }));
        }
    }

    fn wake_stream(&mut self, sid: u32) {
        if self.send_window <= 0 {
            return;
        }
        if let Some(st) = self.streams.get_mut(&sid)
            && st.send_blocked
            && st.send_window > 0
        {
            st.send_blocked = false;
            self.events
                .push_back(Queued::Event(Event::Writable { stream: sid }));
        }
    }

    // ----- output -------------------------------------------------------------

    fn out_len(&self) -> usize {
        self.out.len() - self.out_start
    }

    fn push_out(&mut self, bytes: &[u8]) {
        self.out.extend_from_slice(bytes);
    }

    fn write_rst(&mut self, sid: u32, code: ErrorCode) {
        encoded(frame::encode_rst_stream(&mut self.out, sid, code));
    }

    fn write_goaway(&mut self, last: u32, code: ErrorCode) {
        encoded(frame::encode_goaway(&mut self.out, last, code, &[]));
    }

    fn write_window_update(&mut self, sid: u32, inc: u32) {
        encoded(frame::encode_window_update(&mut self.out, sid, inc));
    }
}

/// Clamps configured values into their protocol ranges.
fn clamp(s: &mut ServerSettings) {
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

/// `content-length` (RFC 9113 8.1.1): one value, or repeated identical values.
fn content_length(fields: &[HeaderField]) -> Result<Option<u64>, ()> {
    let mut found = None;
    for (_, value) in fields
        .iter()
        .filter(|(n, _)| n.as_slice() == b"content-length")
    {
        if value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
            return Err(());
        }
        let parsed: u64 = std::str::from_utf8(value)
            .map_err(|_| ())?
            .parse()
            .map_err(|_| ())?;
        match found {
            None => found = Some(parsed),
            Some(prev) if prev == parsed => {}
            Some(_) => return Err(()),
        }
    }
    Ok(found)
}

/// Fields that must not enter the shared dynamic table.
fn indexing_for(name: &[u8]) -> Indexing {
    match name {
        b"authorization" | b"cookie" | b"set-cookie" | b"proxy-authorization" => Indexing::Never,
        _ => Indexing::Incremental,
    }
}

/// Every encoder call here is within range by construction (stream ids come
/// from the parser, lengths are bounded by the frame size), so an error would
/// be a bug, not a peer error.
fn encoded(r: Result<(), EncodeError>) {
    debug_assert!(r.is_ok(), "frame encoding failed: {r:?}");
}
