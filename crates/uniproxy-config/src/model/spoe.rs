//! SPOE (Stream Processing Offload Engine): external agents spoken to over SPOP.

use std::time::Duration;

use super::listen::Address;
use super::route::{NamedText, RuleText};

/// One SPOE engine declared in the top-level `spoe` block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpoeEngine {
    pub name: String,
    /// Agent server addresses (TCP or Unix sockets), non-empty.
    pub to: Vec<Address>,
    pub timeouts: SpoeTimeouts,
    /// Maximum frame size in bytes (`256..=16 MiB`). Default `16380`.
    pub max_frame_size: u32,
    /// Maximum outstanding frames per connection when pipelining. Default `20`.
    pub max_waiting_frames: u32,
    /// Announce `pipelining` capability. Default `true`.
    pub pipelining: bool,
    /// Keep processing later events after an error on this stream. Default `false`.
    pub continue_on_error: bool,
    /// Allow the agent to create variables not referenced in the configuration, including `proc.`.
    /// Default `false`.
    pub force_set_var: bool,
    /// Variable name (under `txn.<var_prefix>.`) receiving the error code on failure.
    pub set_on_error: Option<String>,
    /// Variable name (under `txn.<var_prefix>.`) receiving the last call latency in ms.
    pub set_process_time: Option<String>,
    /// Variable name (under `txn.<var_prefix>.`) receiving the cumulative latency in ms.
    pub set_total_time: Option<String>,
    /// Additional variable names (without scope or prefix) the agent may set without `force_set_var`.
    pub register_var_names: Vec<String>,
    /// Prefix placed between scope and variable name. Defaults to `name`.
    pub var_prefix: String,
    /// Messages of this engine, in declaration order.
    pub messages: Vec<SpoeMessage>,
    /// Groups of messages sent by `send-spoe-group`, in declaration order.
    pub groups: Vec<SpoeGroup>,
    /// Optional active SPOP health checks (`HELLO` with `healthcheck: true`).
    pub health: Option<SpoeHealth>,
    /// Logging of SPOE events and groups.
    pub log: SpoeLog,
    /// Where this engine is declared in the config file.
    pub file: String,
    pub line: usize,
}

impl SpoeEngine {
    /// Default maximum SPOP frame size (`16384 - 4`, matching HAProxy and `uniproxy-spoe`).
    pub const DEFAULT_MAX_FRAME_SIZE: u32 = 16_380;
    /// Minimum allowed SPOP frame size (SPOE.txt 3.2).
    pub const MIN_FRAME_SIZE: u32 = 256;
    /// The largest SPOP frame: many questions may wait at a time, each as large as this.
    pub const MAX_FRAME_SIZE: u32 = 65_536;
    /// Default maximum frames waiting for ACK per connection.
    pub const DEFAULT_MAX_WAITING_FRAMES: u32 = 20;
    /// Upper bound on `max_waiting_frames`.
    pub const MAX_WAITING_FRAMES: u32 = 65_535;
}

/// Timeouts of a SPOE engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpoeTimeouts {
    /// Time allowed for connect + `AGENT-HELLO`. Default `1s`.
    pub hello: Duration,
    /// Time an idle agent connection stays open before closing. Default `30s`.
    pub idle: Duration,
    /// Time allowed for one question end-to-end, including waiting for a connection. Default `100ms`:
    /// an agent that hangs must not hold up every request for longer than somebody notices.
    pub processing: Duration,
}

impl Default for SpoeTimeouts {
    fn default() -> Self {
        Self {
            hello: Duration::from_secs(1),
            idle: Duration::from_secs(30),
            processing: Duration::from_millis(100),
        }
    }
}

/// Events on which a SPOE message may fire (SPOE.txt 2.3 and 3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SpoeEvent {
    OnClientSession,
    OnServerSession,
    OnFrontendTcpRequest,
    OnSwitchingRules,
    OnBackendTcpRequest,
    OnTcpResponse,
    OnFrontendHttpRequest,
    OnBackendHttpRequest,
    OnHttpResponse,
}

impl SpoeEvent {
    /// All supported event names, in HAProxy order.
    pub const ALL: &[SpoeEvent] = &[
        SpoeEvent::OnClientSession,
        SpoeEvent::OnServerSession,
        SpoeEvent::OnFrontendTcpRequest,
        SpoeEvent::OnSwitchingRules,
        SpoeEvent::OnBackendTcpRequest,
        SpoeEvent::OnTcpResponse,
        SpoeEvent::OnFrontendHttpRequest,
        SpoeEvent::OnBackendHttpRequest,
        SpoeEvent::OnHttpResponse,
    ];

    /// HAProxy event keyword.
    pub const fn as_str(self) -> &'static str {
        match self {
            SpoeEvent::OnClientSession => "on-client-session",
            SpoeEvent::OnServerSession => "on-server-session",
            SpoeEvent::OnFrontendTcpRequest => "on-frontend-tcp-request",
            SpoeEvent::OnSwitchingRules => "on-switching-rules",
            SpoeEvent::OnBackendTcpRequest => "on-backend-tcp-request",
            SpoeEvent::OnTcpResponse => "on-tcp-response",
            SpoeEvent::OnFrontendHttpRequest => "on-frontend-http-request",
            SpoeEvent::OnBackendHttpRequest => "on-backend-http-request",
            SpoeEvent::OnHttpResponse => "on-http-response",
        }
    }

    /// Parses a HAProxy event keyword.
    pub fn parse(name: &str) -> Option<SpoeEvent> {
        Self::ALL.iter().copied().find(|e| e.as_str() == name)
    }
}

/// One SPOE message (`spoe-message`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpoeMessage {
    pub name: String,
    /// Event that sends this message, or `None` when sent only via a group.
    pub event: Option<SpoeEvent>,
    /// Optional `if ...` or `unless ...` condition, with its position.
    pub cond: Option<RuleText>,
    /// Message-local ACLs (`acl` lines inside `spoe-message`).
    pub acls: Vec<NamedText>,
    /// Arguments sent in declaration order.
    pub args: Vec<SpoeArg>,
    pub line: usize,
    pub col: usize,
}

/// One argument of a SPOE message: optional name and sample expression.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpoeArg {
    /// Argument name, or empty for a positional argument.
    pub name: String,
    /// Sample expression text with its location in the config file.
    pub expr: RuleText,
}

/// One SPOE group (`spoe-group`): a non-empty list of message names in the same engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpoeGroup {
    pub name: String,
    pub messages: Vec<String>,
    pub line: usize,
    pub col: usize,
}

/// Active SPOP health check settings for an engine's agent servers (`option spop-check`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpoeHealth {
    pub every: Duration,
    pub timeout: Duration,
    pub rise: u32,
    pub fall: u32,
}

impl Default for SpoeHealth {
    fn default() -> Self {
        Self {
            every: Duration::from_secs(5),
            timeout: Duration::from_secs(2),
            rise: 2,
            fall: 3,
        }
    }
}

/// Logging settings of a SPOE engine (SPOE.txt 4).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SpoeLog {
    /// Whether SPOE lines are emitted at all. Default `false`.
    pub enabled: bool,
    /// Include the global log output/targets (`log global`).
    pub global: bool,
    /// Suppress lines for normal (status 0) exchanges (`option dontlog-normal`).
    pub dontlog_normal: bool,
    /// Additional syslog targets (HAProxy `log` directives without the keyword).
    pub targets: Vec<RuleText>,
    /// Named `loggers` lists.
    pub to: Vec<RuleText>,
    /// Optional syslog tag override.
    pub tag: Option<String>,
}
