//! HAProxy-side SPOP session: a sans-IO state machine.
//!
//! The caller owns the socket. It calls [`ClientSession::take_outbound`] and writes the bytes,
//! calls [`ClientSession::feed`] with whatever it read, and calls
//! [`ClientSession::notify`] to get the bytes of a NOTIFY. Timeouts are plain values in
//! [`ClientConfig::timeouts`]; the caller starts and checks its own timers.
//!
//! States: `AwaitingAgentHello` -> `Ready` -> `Closing` -> `Closed`. A protocol error moves the
//! session to `Closing` and queues a HAPROXY-DISCONNECT with the matching status. The agent
//! answers with AGENT-DISCONNECT, which moves the session to `Closed`.

use std::collections::BTreeSet;
use std::fmt;
use std::time::Duration;

use crate::ack::{Action, decode_ack};
use crate::disconnect::{decode_disconnect, disconnect_frame};
use crate::error::{Error, StatusCode};
use crate::frame::{Frame, FrameDecoder, FrameType};
use crate::hello::{
    AgentHello, DEFAULT_MAX_FRAME_SIZE, HaproxyHello, MIN_FRAME_SIZE, SUPPORTED_VERSION_TEXT,
    Version, decode_agent_hello, haproxy_hello_frame,
};
use crate::notify::{Message, notify_frame};

/// The largest max-frame-size this implementation accepts in its configuration (16 MiB).
pub const MAX_FRAME_SIZE_LIMIT: u32 = 16 * 1024 * 1024;

/// Timeouts from `spoe-agent` (SPOE.txt 2.2). The caller enforces them. `None` means no
/// timeout, as in HAProxy. `hello` and `idle` are deprecated in HAProxy and kept for
/// configuration compatibility.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Timeouts {
    /// Time allowed for the AGENT-HELLO.
    pub hello: Option<Duration>,
    /// Time an idle connection may stay open.
    pub idle: Option<Duration>,
    /// Time allowed for one event: encode, send NOTIFY, get ACK, apply actions.
    pub processing: Option<Duration>,
}

/// Configuration of a client session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientConfig {
    /// Largest frame HAProxy accepts and announces. Must be in `256..=16 MiB`.
    pub max_frame_size: u32,
    /// Announce `pipelining`. Pipelining is used only if the agent also announces it.
    pub pipelining: bool,
    /// Send the `healthcheck` item (health-check connections only).
    pub healthcheck: bool,
    /// Engine identifier sent as `engine-id`.
    pub engine_id: Option<String>,
    /// Most frames that may wait for an ACK at once (`max-waiting-frames`, deprecated in
    /// HAProxy but still a useful bound). Must be at least 1.
    pub max_outstanding: usize,
    /// Timeouts for the caller to enforce.
    pub timeouts: Timeouts,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            max_frame_size: DEFAULT_MAX_FRAME_SIZE,
            pipelining: true,
            healthcheck: false,
            engine_id: None,
            max_outstanding: 20,
            timeouts: Timeouts::default(),
        }
    }
}

/// Where the session is in the protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// HAPROXY-HELLO queued, waiting for AGENT-HELLO.
    AwaitingAgentHello,
    /// Handshake done: NOTIFY and ACK may flow.
    Ready,
    /// We sent HAPROXY-DISCONNECT (or the caller asked to close). Waiting for AGENT-DISCONNECT.
    Closing,
    /// AGENT-DISCONNECT received or the stream ended. Nothing more to do.
    Closed,
}

/// What the agent agreed to during the handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentInfo {
    /// The SPOP version in use.
    pub version: Version,
    /// The frame size in use for both directions from now on.
    pub max_frame_size: u32,
    /// Whether pipelining is on (both sides announced it).
    pub pipelining: bool,
    /// Capabilities the agent announced.
    pub capabilities: Vec<String>,
}

/// Something the caller must act on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// The handshake completed.
    Ready(AgentInfo),
    /// An ACK matched an outstanding NOTIFY.
    Ack {
        /// Stream of the NOTIFY.
        stream_id: u64,
        /// Frame of the NOTIFY.
        frame_id: u64,
        /// Actions to apply, with invalid variable names already removed.
        actions: Vec<Action>,
    },
    /// The agent sent AGENT-DISCONNECT.
    Disconnect {
        /// Why the agent is closing.
        status: StatusCode,
        /// Free text from the agent.
        message: String,
    },
    /// A protocol error was detected here. A HAPROXY-DISCONNECT was queued (when the session
    /// was not already closing).
    Error {
        /// Status code to report.
        status: StatusCode,
        /// Reason, for logs.
        reason: &'static str,
    },
}

/// Counters for things that were tolerated but not acted on.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    /// ACKs for a frame that was cancelled or is otherwise no longer outstanding.
    pub stray_acks: u64,
    /// Frames of unknown type, or any frame received while closing.
    pub ignored_frames: u64,
    /// Actions dropped because their variable name is not valid.
    pub invalid_var_names: u64,
    /// Actions skipped because their type or scope is unknown.
    pub unknown_actions: u64,
}

/// Errors from the caller-facing methods.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionError {
    /// The configuration is out of range.
    InvalidConfig(&'static str),
    /// NOTIFY needs a `Ready` session.
    NotReady(State),
    /// Stream and frame identifiers must be non-zero.
    InvalidFrameId,
    /// A frame with the same identifiers is already outstanding.
    DuplicateFrame {
        /// Stream identifier.
        stream_id: u64,
        /// Frame identifier.
        frame_id: u64,
    },
    /// Too many frames are waiting for an ACK (1 when pipelining is off).
    TooManyOutstanding {
        /// The limit in force.
        limit: usize,
    },
    /// The NOTIFY is larger than the negotiated max-frame-size.
    FrameTooBig {
        /// Frame length without the prefix.
        len: usize,
        /// Negotiated limit.
        max: u32,
    },
    /// The messages could not be encoded.
    Encode(Error),
}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SessionError::InvalidConfig(text) => write!(f, "invalid configuration: {text}"),
            SessionError::NotReady(state) => write!(f, "session is {state:?}, not Ready"),
            SessionError::InvalidFrameId => write!(f, "stream and frame ids must be non-zero"),
            SessionError::DuplicateFrame {
                stream_id,
                frame_id,
            } => {
                write!(f, "frame {stream_id}/{frame_id} is already outstanding")
            }
            SessionError::TooManyOutstanding { limit } => {
                write!(f, "more than {limit} frames are waiting for an ACK")
            }
            SessionError::FrameTooBig { len, max } => {
                write!(f, "NOTIFY of {len} bytes exceeds max-frame-size {max}")
            }
            SessionError::Encode(err) => write!(f, "cannot encode NOTIFY: {err}"),
        }
    }
}

impl std::error::Error for SessionError {}

/// The HAProxy side of one SPOP connection.
#[derive(Debug)]
pub struct ClientSession {
    state: State,
    config: ClientConfig,
    max_frame_size: u32,
    pipelining: bool,
    decoder: FrameDecoder,
    outbound: Vec<u8>,
    outstanding: BTreeSet<(u64, u64)>,
    max_stream_sent: u64,
    agent: Option<AgentInfo>,
    stats: Stats,
}

impl ClientSession {
    /// Creates a session and queues HAPROXY-HELLO. Read it with [`take_outbound`].
    ///
    /// [`take_outbound`]: ClientSession::take_outbound
    pub fn new(config: ClientConfig) -> Result<Self, SessionError> {
        if !(MIN_FRAME_SIZE..=MAX_FRAME_SIZE_LIMIT).contains(&config.max_frame_size) {
            return Err(SessionError::InvalidConfig(
                "max-frame-size must be within 256..=16 MiB",
            ));
        }
        if config.max_outstanding == 0 {
            return Err(SessionError::InvalidConfig(
                "max-waiting-frames must be at least 1",
            ));
        }
        let hello = HaproxyHello {
            supported_versions: SUPPORTED_VERSION_TEXT.to_string(),
            max_frame_size: config.max_frame_size,
            capabilities: if config.pipelining {
                vec!["pipelining".to_string()]
            } else {
                Vec::new()
            },
            healthcheck: config.healthcheck,
            engine_id: config.engine_id.clone(),
        };
        let hello_bytes = haproxy_hello_frame(&hello)
            .map_err(|_| SessionError::InvalidConfig("HAPROXY-HELLO does not fit"))?;
        Ok(Self {
            state: State::AwaitingAgentHello,
            max_frame_size: config.max_frame_size,
            decoder: FrameDecoder::new(config.max_frame_size),
            config,
            pipelining: false,
            outbound: hello_bytes,
            outstanding: BTreeSet::new(),
            max_stream_sent: 0,
            agent: None,
            stats: Stats::default(),
        })
    }

    /// The current state.
    pub fn state(&self) -> State {
        self.state
    }

    /// What the agent agreed to, once the handshake completed.
    pub fn agent(&self) -> Option<&AgentInfo> {
        self.agent.as_ref()
    }

    /// The frame size in force: the configured one before the handshake, the negotiated one
    /// after.
    pub fn max_frame_size(&self) -> u32 {
        self.max_frame_size
    }

    /// Frames waiting for an ACK.
    pub fn outstanding(&self) -> usize {
        self.outstanding.len()
    }

    /// Counters.
    pub fn stats(&self) -> Stats {
        self.stats
    }

    /// The timeouts, for the caller to enforce.
    pub fn timeouts(&self) -> &Timeouts {
        &self.config.timeouts
    }

    /// Takes the bytes the session wants written: the HELLO first, then any DISCONNECT queued
    /// by a protocol error.
    pub fn take_outbound(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.outbound)
    }

    /// Processes bytes received from the agent and returns the events they produced.
    pub fn feed(&mut self, input: &[u8]) -> Vec<Event> {
        let mut events = Vec::new();
        if self.state == State::Closed {
            return events;
        }
        self.decoder.push(input);
        loop {
            match self.decoder.next_frame() {
                Ok(None) => break,
                Ok(Some(frame)) => {
                    self.on_frame(frame, &mut events);
                }
                Err(err) => {
                    let poisoned = self.decoder.is_poisoned();
                    self.fail(err.status(), err.reason(), &mut events);
                    if poisoned {
                        break;
                    }
                }
            }
            if self.state == State::Closed {
                break;
            }
        }
        events
    }

    /// Reports that the connection ended. Returns an I/O error event unless the agent had
    /// already sent AGENT-DISCONNECT.
    pub fn on_eof(&mut self) -> Option<Event> {
        if self.state == State::Closed {
            return None;
        }
        self.state = State::Closed;
        Some(Event::Error {
            status: StatusCode::IO,
            reason: "connection closed before AGENT-DISCONNECT",
        })
    }

    /// The bytes of a NOTIFY for `messages`, to be written by the caller. The frame is
    /// registered as outstanding until its ACK arrives or [`cancel`](ClientSession::cancel) is
    /// called.
    pub fn notify(
        &mut self,
        stream_id: u64,
        frame_id: u64,
        messages: &[Message],
    ) -> Result<Vec<u8>, SessionError> {
        if self.state != State::Ready {
            return Err(SessionError::NotReady(self.state));
        }
        if stream_id == 0 || frame_id == 0 {
            return Err(SessionError::InvalidFrameId);
        }
        if self.outstanding.contains(&(stream_id, frame_id)) {
            return Err(SessionError::DuplicateFrame {
                stream_id,
                frame_id,
            });
        }
        let limit = if self.pipelining {
            self.config.max_outstanding
        } else {
            1
        };
        if self.outstanding.len() >= limit {
            return Err(SessionError::TooManyOutstanding { limit });
        }
        let bytes = notify_frame(stream_id, frame_id, messages).map_err(SessionError::Encode)?;
        let body = bytes.len() - 4;
        if body > self.max_frame_size as usize {
            return Err(SessionError::FrameTooBig {
                len: body,
                max: self.max_frame_size,
            });
        }
        self.outstanding.insert((stream_id, frame_id));
        self.max_stream_sent = self.max_stream_sent.max(stream_id);
        Ok(bytes)
    }

    /// Forgets an outstanding frame, for example after the caller's timeout fired. A late ACK
    /// for it is then counted as stray and ignored. Returns whether it was outstanding.
    pub fn cancel(&mut self, stream_id: u64, frame_id: u64) -> bool {
        self.outstanding.remove(&(stream_id, frame_id))
    }

    /// Starts a close from our side. Returns the HAPROXY-DISCONNECT bytes and moves the session
    /// to `Closing`. Empty if the session is already closing or closed.
    pub fn disconnect(&mut self, status: StatusCode, message: &str) -> Vec<u8> {
        if matches!(self.state, State::Closing | State::Closed) {
            return Vec::new();
        }
        self.state = State::Closing;
        disconnect_frame(FrameType::HaproxyDisconnect, status, message).unwrap_or_default()
    }

    fn on_frame(&mut self, frame: Frame, events: &mut Vec<Event>) {
        let kind = frame.kind();
        if self.state == State::Closing && kind != Some(FrameType::AgentDisconnect) {
            self.stats.ignored_frames += 1;
            return;
        }
        if !frame.has_fin() {
            self.fail(
                StatusCode::FRAGMENTATION_NOT_SUPPORTED,
                "payload fragmentation is not supported",
                events,
            );
            return;
        }
        match kind {
            Some(FrameType::AgentHello) => self.on_agent_hello(&frame, events),
            Some(FrameType::AgentDisconnect) => self.on_agent_disconnect(&frame, events),
            Some(FrameType::Ack) => self.on_ack(&frame, events),
            // Only HAProxy sends these (SPOE.txt 3.2.2): from an agent they are a protocol error.
            Some(FrameType::HaproxyHello | FrameType::HaproxyDisconnect | FrameType::Notify) => {
                self.fail(StatusCode::INVALID, "frame type that only HAProxy sends", events);
            }
            _ => self.stats.ignored_frames += 1,
        }
    }

    fn on_agent_hello(&mut self, frame: &Frame, events: &mut Vec<Event>) {
        if self.state != State::AwaitingAgentHello {
            self.fail(StatusCode::INVALID, "unexpected AGENT-HELLO", events);
            return;
        }
        if frame.stream_id != 0 || frame.frame_id != 0 {
            self.fail(
                StatusCode::INVALID,
                "AGENT-HELLO must use stream 0, frame 0",
                events,
            );
            return;
        }
        let hello: AgentHello = match decode_agent_hello(&frame.payload, self.config.max_frame_size)
        {
            Ok(hello) => hello,
            Err(err) => {
                self.fail(err.status(), err.reason(), events);
                return;
            }
        };
        let pipelining =
            self.config.pipelining && hello.capabilities.iter().any(|c| c == "pipelining");
        self.max_frame_size = hello.max_frame_size;
        self.decoder.set_max_frame_size(hello.max_frame_size);
        self.pipelining = pipelining;
        let info = AgentInfo {
            version: hello.version,
            max_frame_size: hello.max_frame_size,
            pipelining,
            capabilities: hello.capabilities,
        };
        self.agent = Some(info.clone());
        self.state = State::Ready;
        events.push(Event::Ready(info));
    }

    /// AGENT-DISCONNECT is accepted in any state. SPOE.txt 3.2.3 lets an agent refuse during
    /// the handshake with this frame. HAProxy 3.x treats it as invalid there.
    fn on_agent_disconnect(&mut self, frame: &Frame, events: &mut Vec<Event>) {
        if frame.stream_id != 0 || frame.frame_id != 0 {
            self.fail(
                StatusCode::INVALID,
                "AGENT-DISCONNECT must use stream 0, frame 0",
                events,
            );
            return;
        }
        match decode_disconnect(&frame.payload) {
            Ok(d) => {
                self.state = State::Closed;
                events.push(Event::Disconnect {
                    status: d.status,
                    message: d.message,
                });
            }
            Err(err) => self.fail(err.status(), err.reason(), events),
        }
    }

    fn on_ack(&mut self, frame: &Frame, events: &mut Vec<Event>) {
        if frame.stream_id == 0 {
            self.fail(StatusCode::INVALID, "ACK with stream-id 0", events);
            return;
        }
        if frame.frame_id == 0 {
            self.fail(StatusCode::INVALID, "ACK with frame-id 0", events);
            return;
        }
        if self.state != State::Ready {
            self.fail(StatusCode::INVALID, "ACK before the handshake", events);
            return;
        }
        // An ACK for a frame we do not know is stray when its stream was used before: the frame
        // was cancelled or timed out. An ACK for a stream we never used is a protocol error.
        // HAProxy checks the frame-id per stream; this session keeps no per-stream state.
        if self.outstanding.remove(&(frame.stream_id, frame.frame_id)) {
            match decode_ack(&frame.payload) {
                Ok(batch) => {
                    self.stats.invalid_var_names += u64::from(batch.invalid_names);
                    self.stats.unknown_actions += u64::from(batch.unknown);
                    events.push(Event::Ack {
                        stream_id: frame.stream_id,
                        frame_id: frame.frame_id,
                        actions: batch.actions,
                    });
                }
                Err(err) => self.fail(err.status(), err.reason(), events),
            }
        } else if frame.stream_id > self.max_stream_sent {
            self.fail(
                StatusCode::FRAME_ID_NOT_FOUND,
                "ACK for a stream never sent",
                events,
            );
        } else {
            self.stats.stray_acks += 1;
        }
    }

    /// Records a fatal protocol error. Only the first one counts: once closing, later errors
    /// are dropped, and the first error event is the one the caller sees.
    fn fail(&mut self, status: StatusCode, reason: &'static str, events: &mut Vec<Event>) {
        if matches!(self.state, State::Closing | State::Closed) {
            return;
        }
        let was_handshaking = matches!(self.state, State::AwaitingAgentHello | State::Ready);
        self.state = State::Closing;
        if was_handshaking
            && let Ok(bytes) = disconnect_frame(FrameType::HaproxyDisconnect, status, reason)
        {
            self.outbound.extend(bytes);
        }
        events.push(Event::Error { status, reason });
    }
}
