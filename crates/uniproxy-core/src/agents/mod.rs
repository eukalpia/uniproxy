//! SPOE external agents: one background thread per engine with pooled, pipelined SPOP
//! connections, round-robin server selection with failure backoff, and bounded queues.
//!
//! Callers never block the event loop: [`AgentSet::ask`] submits a question over an
//! [`uniproxy_rt::channel`] and awaits the reply channel under `timeout processing`.

pub mod compile;
mod conn;
mod engine;
mod health;

pub use compile::{SpoeStreamState, compile_registry};

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use uniproxy_config::model::{Address, SpoeEngine, SpoeHealth};
use uniproxy_rt as rt;
use uniproxy_spoe::{Action, Message, StatusCode};

/// HAProxy SPOE.txt 2.2 error code: `timeout processing` expired.
pub const ERR_TIMEOUT: u32 = 1;
/// HAProxy SPOE.txt 2.2 error code: resource allocation error (waiting queue full).
pub const ERR_RESOURCE: u32 = 2;
/// HAProxy SPOE.txt 2.2 error code: NOTIFY frame exceeds negotiated `max-frame-size`.
pub const ERR_TOO_BIG: u32 = 3;
/// HAProxy SPOE.txt 2.2 error code: processing interrupted.
pub const ERR_INTERRUPT: u32 = 5;
/// HAProxy SPOE.txt 2.2 error code: unknown error.
pub const ERR_UNKNOWN: u32 = 255;
/// Base offset added to SPOP wire status codes (SPOE.txt 2.2: `256 + N`).
pub const ERR_SPOP_BASE: u32 = 256;

/// Default maximum questions waiting or in flight per engine.
/// Generous so a busy site sending 10,000+ questions/s does not trip the bound under honest load,
/// while memory per engine stays strictly bounded when agents stall.
pub const DEFAULT_MAX_PENDING: usize = 16_384;
/// Maximum actions accepted in a single agent answer (matching `uniproxy_spoe`'s 256-item cap).
pub const MAX_ACTIONS_PER_ANSWER: usize = 256;
/// Default cap on concurrent connections opened per agent server. They are opened only while questions
/// wait. An agent that takes one question at a time needs one for each that it works on.
pub const DEFAULT_MAX_CONNS_PER_SERVER: usize = 256;

/// Converts a SPOP protocol status code into its HAProxy `set-on-error` integer (`256 + N`).
pub const fn spop_error(status: StatusCode) -> u32 {
    ERR_SPOP_BASE + status.0
}

/// Callback invoked for SPOE activity log lines (SPOE.txt 4).
/// Arguments: `(is_error, line)`.
pub type LogCallback = Arc<dyn Fn(bool, &str) + Send + Sync>;

/// What triggered an agent question, used for SPOE logging (`<EVENT:name>` / `<GROUP:name>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallKind {
    Event(String),
    Group(String),
}

impl CallKind {
    pub(crate) fn label(&self) -> (&'static str, &str) {
        match self {
            CallKind::Event(name) => ("EVENT", name.as_str()),
            CallKind::Group(name) => ("GROUP", name.as_str()),
        }
    }
}

/// Answer returned by [`AgentSet::ask`] or [`EngineHandle::ask`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentAnswer {
    /// `Ok(actions)` from the agent's ACK, or `Err(code)` using HAProxy SPOE.txt 2.2 codes.
    pub outcome: Result<Vec<Action>, u32>,
    /// Elapsed wall-clock time for this call in milliseconds (`set-process-time`).
    pub process_ms: u64,
}

/// Configuration for one SPOE engine thread.
#[derive(Clone)]
pub struct EngineConfig {
    pub name: String,
    pub servers: Vec<Address>,
    pub hello_timeout: Duration,
    pub idle_timeout: Duration,
    pub processing_timeout: Duration,
    pub max_frame_size: u32,
    pub max_waiting_frames: usize,
    pub pipelining: bool,
    pub max_pending: usize,
    pub max_conns_per_server: usize,
    pub health: Option<SpoeHealth>,
    pub dontlog_normal: bool,
    pub log: Option<LogCallback>,
}

impl std::fmt::Debug for EngineConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EngineConfig")
            .field("name", &self.name)
            .field("servers", &self.servers)
            .field("hello_timeout", &self.hello_timeout)
            .field("idle_timeout", &self.idle_timeout)
            .field("processing_timeout", &self.processing_timeout)
            .field("max_frame_size", &self.max_frame_size)
            .field("max_waiting_frames", &self.max_waiting_frames)
            .field("pipelining", &self.pipelining)
            .field("max_pending", &self.max_pending)
            .field("max_conns_per_server", &self.max_conns_per_server)
            .field("health", &self.health)
            .finish()
    }
}

impl EngineConfig {
    /// Builds an [`EngineConfig`] from a decoded [`SpoeEngine`].
    pub fn from_model(engine: &SpoeEngine, log: Option<LogCallback>) -> Self {
        Self {
            name: engine.name.clone(),
            servers: engine.to.clone(),
            hello_timeout: engine.timeouts.hello,
            idle_timeout: engine.timeouts.idle,
            processing_timeout: engine.timeouts.processing,
            max_frame_size: engine.max_frame_size,
            max_waiting_frames: (engine.max_waiting_frames as usize).max(1),
            pipelining: engine.pipelining,
            max_pending: DEFAULT_MAX_PENDING,
            max_conns_per_server: DEFAULT_MAX_CONNS_PER_SERVER,
            health: engine.health,
            dontlog_normal: engine.log.dontlog_normal,
            log,
        }
    }
}

/// Handle to one running SPOE engine thread.
pub struct EngineHandle {
    tx: rt::Sender<engine::EngineMsg>,
    in_flight: Arc<AtomicUsize>,
    stopped: Arc<AtomicBool>,
    max_pending: usize,
    processing_timeout: Duration,
}

impl EngineHandle {
    /// Starts the dedicated thread for one SPOE engine.
    pub fn start(config: EngineConfig) -> Result<Self, String> {
        if config.servers.is_empty() {
            return Err(format!("spoe.{}: no agent servers configured", config.name));
        }
        if config.max_pending == 0 {
            return Err(format!("spoe.{}: max_pending must be at least 1", config.name));
        }
        let max_pending = config.max_pending;
        let processing_timeout = config.processing_timeout;
        let in_flight = Arc::new(AtomicUsize::new(0));
        let stopped = Arc::new(AtomicBool::new(false));
        let tx = engine::spawn_thread(config, Arc::clone(&stopped))?;
        Ok(Self {
            tx,
            in_flight,
            stopped,
            max_pending,
            processing_timeout,
        })
    }

    /// Sends one SPOE question to this engine and awaits its answer within `processing_timeout`.
    pub async fn ask(&self, call: CallKind, messages: Vec<Message>) -> AgentAnswer {
        let started = Instant::now();
        let Some(_slot) = SlotGuard::acquire(&self.in_flight, self.max_pending) else {
            return AgentAnswer {
                outcome: Err(ERR_RESOURCE),
                process_ms: 0,
            };
        };
        let deadline = started + self.processing_timeout;
        let (reply_tx, reply_rx) = rt::channel();
        self.tx.send(engine::EngineMsg::Ask(engine::PendingCall {
            call,
            messages,
            started,
            deadline,
            reply: reply_tx,
        }));
        match rt::timeout(self.processing_timeout, reply_rx.recv()).await {
            Ok(Some(answer)) => answer,
            Ok(None) => AgentAnswer {
                outcome: Err(spop_error(StatusCode::IO)),
                process_ms: elapsed_ms(started),
            },
            Err(_) => AgentAnswer {
                outcome: Err(ERR_TIMEOUT),
                process_ms: elapsed_ms(started),
            },
        }
    }

    /// Tells the engine thread to shut down.
    pub fn stop(&self) {
        if !self.stopped.swap(true, Ordering::AcqRel) {
            self.tx.send(engine::EngineMsg::Stop);
        }
    }
}

impl Drop for EngineHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

/// All configured SPOE engines of the process, each served by its own thread.
#[derive(Default)]
pub struct AgentSet {
    engines: HashMap<String, EngineHandle>,
}

impl std::fmt::Debug for AgentSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentSet")
            .field("engines", &self.engines.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl AgentSet {
    /// Starts one background thread per engine in `configs`.
    pub fn start(configs: Vec<EngineConfig>) -> Result<Self, String> {
        let mut engines = HashMap::with_capacity(configs.len());
        for config in configs {
            let name = config.name.clone();
            let handle = EngineHandle::start(config)?;
            engines.insert(name, handle);
        }
        Ok(Self { engines })
    }

    /// Starts all SPOE engines from a decoded configuration.
    pub fn from_config(
        config: &uniproxy_config::Config,
        mut log_for: impl FnMut(&SpoeEngine) -> Option<LogCallback>,
    ) -> Result<Self, String> {
        if config.spoe.is_empty() {
            return Ok(Self::default());
        }
        let configs = config
            .spoe
            .iter()
            .map(|e| EngineConfig::from_model(e, log_for(e)))
            .collect();
        Self::start(configs)
    }

    /// Whether no SPOE engines are configured.
    pub fn is_empty(&self) -> bool {
        self.engines.is_empty()
    }

    /// Whether an engine with this name is running.
    pub fn has(&self, engine: &str) -> bool {
        self.engines.contains_key(engine)
    }

    /// Asks `engine` with already-evaluated `messages`.
    pub async fn ask(&self, engine: &str, call: CallKind, messages: Vec<Message>) -> AgentAnswer {
        let Some(handle) = self.engines.get(engine) else {
            return AgentAnswer {
                outcome: Err(ERR_UNKNOWN),
                process_ms: 0,
            };
        };
        handle.ask(call, messages).await
    }

    /// Shuts down all engine threads cleanly.
    pub fn stop(&self) {
        for handle in self.engines.values() {
            handle.stop();
        }
    }
}

/// Reserves one slot in the engine's bounded pending-question counter and releases it on drop,
/// even if the caller's future is cancelled mid-flight.
struct SlotGuard<'a> {
    counter: &'a AtomicUsize,
}

impl<'a> SlotGuard<'a> {
    fn acquire(counter: &'a AtomicUsize, max: usize) -> Option<Self> {
        let mut cur = counter.load(Ordering::Relaxed);
        loop {
            if cur >= max {
                return None;
            }
            match counter.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Relaxed) {
                Ok(_) => return Some(Self { counter }),
                Err(next) => cur = next,
            }
        }
    }
}

impl Drop for SlotGuard<'_> {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

pub(crate) fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}
