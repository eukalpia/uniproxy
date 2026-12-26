//! Per-engine SPOE dispatcher thread: connection pool, round-robin selection, exponential backoff,
//! timeouts (`hello`, `idle`, `processing`), and SPOE activity logging.

use std::collections::{HashMap, VecDeque};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use uniproxy_config::model::Address;
use uniproxy_rt as rt;
use uniproxy_spoe::{ClientConfig, ClientSession, Event, Message, SessionError, StatusCode, Timeouts};

use super::conn::{Conn, ConnState, SocketHandles, spawn_connection};
use super::health::spawn_health_checks;
use super::{
    AgentAnswer, CallKind, ERR_TIMEOUT, ERR_TOO_BIG, ERR_UNKNOWN, EngineConfig,
    MAX_ACTIONS_PER_ANSWER, elapsed_ms, spop_error,
};

/// Initial backoff after a server connect/protocol failure; doubles up to `MAX_BACKOFF`.
const INITIAL_BACKOFF: Duration = Duration::from_millis(50);
const MAX_BACKOFF: Duration = Duration::from_secs(5);
/// Maximum concurrent connecting sockets to a single server at once.
const MAX_CONNECTING_PER_SERVER: usize = 2;
/// After so many questions without an answer in time, one after the other, a connection is given up.
const SILENT_THRESHOLD: u32 = 3;
/// What is still to be written to a connection that is given up has so much time.
const FAREWELL: Duration = Duration::from_secs(1);

pub(crate) struct PendingCall {
    pub(crate) call: CallKind,
    pub(crate) messages: Vec<Message>,
    pub(crate) started: Instant,
    pub(crate) deadline: Instant,
    pub(crate) reply: rt::Sender<AgentAnswer>,
}

pub(crate) enum EngineMsg {
    Ask(PendingCall),
    Connected { conn_id: u64, write_tx: rt::Sender<Vec<u8>> },
    ConnectFailed { conn_id: u64, timed_out: bool },
    Data { conn_id: u64, bytes: Vec<u8> },
    Eof { conn_id: u64 },
    Health { server: usize, ok: bool },
    Stop,
}

struct ServerState {
    addr: Address,
    backoff: Duration,
    retry_after: Option<Instant>,
    last_fail_timeout: bool,
    healthy: bool,
    health_ok: u32,
    health_fail: u32,
    open_conns: usize,
}

impl ServerState {
    fn new(addr: Address) -> Self {
        Self {
            addr,
            backoff: Duration::ZERO,
            retry_after: None,
            last_fail_timeout: false,
            healthy: true,
            health_ok: 0,
            health_fail: 0,
            open_conns: 0,
        }
    }

    fn eligible(&self, now: Instant) -> bool {
        self.healthy && self.retry_after.is_none_or(|at| now >= at)
    }

    fn on_success(&mut self) {
        self.backoff = Duration::ZERO;
        self.retry_after = None;
        self.last_fail_timeout = false;
    }

    fn on_failure(&mut self, now: Instant, timed_out: bool) {
        self.backoff = if self.backoff.is_zero() {
            INITIAL_BACKOFF
        } else {
            (self.backoff * 2).min(MAX_BACKOFF)
        };
        self.retry_after = Some(now + self.backoff);
        self.last_fail_timeout = timed_out;
    }
}

pub(crate) fn spawn_thread(config: EngineConfig, stopped: Arc<AtomicBool>) -> Result<rt::Sender<EngineMsg>, String> {
    let (tx, rx) = rt::channel();
    let engine_tx = tx.clone();
    let name = config.name.clone();
    let thread_name = format!("uniproxy-spoe-{name}");
    let builder = std::thread::Builder::new().name(thread_name).stack_size(1024 * 1024);
    builder
        .spawn(move || {
            rt::block_on(async move {
                let engine = Engine::new(config, engine_tx, stopped);
                engine.run(rx).await;
            });
        })
        .map_err(|e| format!("cannot start thread for spoe.{name}: {e}"))?;
    Ok(tx)
}

struct Engine {
    config: EngineConfig,
    engine_id: String,
    engine_tx: rt::Sender<EngineMsg>,
    stopped: Arc<AtomicBool>,
    handles: SocketHandles,
    servers: Vec<ServerState>,
    rr: usize,
    conns: HashMap<u64, Conn>,
    /// The oldest question first, which is the one whose time is up first.
    waiting: VecDeque<PendingCall>,
    /// When the time of each frame on its way is up, the first one first: all have the same time. Those
    /// that have been answered stay until their turn comes, or until they are too many.
    deadlines: VecDeque<(Instant, u64, (u64, u64))>,
    next_conn_id: u64,
    next_stream_id: u64,
    nb_processed: u64,
    nb_errors: u64,
}

impl Engine {
    fn new(config: EngineConfig, engine_tx: rt::Sender<EngineMsg>, stopped: Arc<AtomicBool>) -> Self {
        let servers = config.servers.iter().cloned().map(ServerState::new).collect();
        Self {
            engine_id: make_engine_id(),
            config,
            engine_tx,
            stopped,
            handles: Rc::new(std::cell::RefCell::new(HashMap::new())),
            servers,
            rr: 0,
            conns: HashMap::new(),
            waiting: VecDeque::new(),
            deadlines: VecDeque::new(),
            next_conn_id: 1,
            next_stream_id: 1,
            nb_processed: 0,
            nb_errors: 0,
        }
    }

    async fn run(mut self, rx: rt::Receiver<EngineMsg>) {
        if let Some(health) = self.config.health {
            let addrs: Vec<Address> = self.servers.iter().map(|s| s.addr.clone()).collect();
            spawn_health_checks(addrs, health, self.engine_tx.clone(), Arc::clone(&self.stopped));
        }
        loop {
            let now = Instant::now();
            self.on_tick(now);
            let msg = match self.next_deadline(now) {
                Some(deadline) => {
                    let wait = deadline.saturating_duration_since(now).max(Duration::from_millis(1));
                    match rt::timeout(wait, rx.recv()).await {
                        Ok(Some(msg)) => msg,
                        Ok(None) => break,
                        Err(_) => continue,
                    }
                }
                None => match rx.recv().await {
                    Some(msg) => msg,
                    None => break,
                },
            };
            match msg {
                EngineMsg::Stop => break,
                EngineMsg::Ask(call) => self.on_ask(call, Instant::now()),
                EngineMsg::Connected { conn_id, write_tx } => self.on_connected(conn_id, write_tx),
                EngineMsg::ConnectFailed { conn_id, timed_out } => {
                    self.on_connect_failed(conn_id, timed_out, Instant::now());
                }
                EngineMsg::Data { conn_id, bytes } => self.on_data(conn_id, &bytes, Instant::now()),
                EngineMsg::Eof { conn_id } => self.on_eof(conn_id, Instant::now()),
                EngineMsg::Health { server, ok } => self.on_health(server, ok, Instant::now()),
            }
        }
        self.shutdown();
    }

    fn on_ask(&mut self, call: PendingCall, now: Instant) {
        if !call.reply.is_wanted() {
            return;
        }
        if now >= call.deadline {
            self.finish_call(call, Err(ERR_TIMEOUT), 0);
            return;
        }
        self.waiting.push_back(call);
        self.dispatch(now);
    }

    fn on_connected(&mut self, conn_id: u64, write_tx: rt::Sender<Vec<u8>>) {
        let Some(conn) = self.conns.get_mut(&conn_id) else {
            // Connection was already timed out or closed while connecting.
            drop(write_tx);
            if let Some(handle) = self.handles.borrow_mut().remove(&conn_id) {
                handle.end();
            }
            return;
        };
        let deadline = match conn.state {
            ConnState::Connecting { deadline } => deadline,
            _ => return,
        };
        conn.state = ConnState::Handshaking { deadline };
        conn.write_tx = Some(write_tx);
    }

    fn on_connect_failed(&mut self, conn_id: u64, timed_out: bool, now: Instant) {
        let Some(conn) = self.conns.remove(&conn_id) else {
            return;
        };
        self.servers[conn.server].open_conns = self.servers[conn.server].open_conns.saturating_sub(1);
        self.servers[conn.server].on_failure(now, timed_out);
        self.dispatch(now);
        if !timed_out && !self.has_any_active_or_eligible(now) {
            // Active failure (e.g. ECONNREFUSED) with no other reachable server: fail fast
            // instead of making queued callers wait out their full processing timeout.
            self.fail_waiting(spop_error(StatusCode::IO));
        }
    }

    fn on_data(&mut self, conn_id: u64, bytes: &[u8], now: Instant) {
        let events = {
            let Some(conn) = self.conns.get_mut(&conn_id) else {
                return;
            };
            let events = conn.session.feed(bytes);
            conn.flush_outbound();
            events
        };
        let mut close_conn = false;
        let mut close_status: Option<StatusCode> = None;
        let mut record_failure = false;
        for event in events {
            match event {
                Event::Ready(info) => {
                    if let Some(conn) = self.conns.get_mut(&conn_id) {
                        let max_outstanding = if info.pipelining {
                            self.config.max_waiting_frames
                        } else {
                            1
                        };
                        conn.state = ConnState::Ready {
                            pipelining: info.pipelining,
                            max_outstanding,
                        };
                        conn.idle_since = Some(now);
                        self.servers[conn.server].on_success();
                    }
                }
                Event::Ack { stream_id, frame_id, mut actions } => {
                    let matched = if let Some(conn) = self.conns.get_mut(&conn_id) {
                        conn.consec_timeouts = 0;
                        let call = conn.in_flight.remove(&(stream_id, frame_id));
                        if conn.in_flight.is_empty() {
                            conn.idle_since = Some(now);
                        }
                        call
                    } else {
                        None
                    };
                    if let Some(call) = matched {
                        actions.truncate(MAX_ACTIONS_PER_ANSWER);
                        self.finish_call(call, Ok(actions), stream_id);
                    }
                }
                Event::Disconnect { status, .. } => {
                    close_conn = true;
                    close_status = Some(status);
                    if status != StatusCode::NORMAL {
                        record_failure = true;
                    }
                }
                Event::Error { status, .. } => {
                    close_conn = true;
                    close_status = Some(status);
                    record_failure = true;
                }
            }
        }
        if close_conn {
            let status = close_status.unwrap_or(StatusCode::IO);
            let fail_code = if status == StatusCode::NORMAL {
                spop_error(StatusCode::IO)
            } else {
                spop_error(status)
            };
            self.remove_conn(conn_id, fail_code, record_failure, false, now);
        }
        self.dispatch(now);
    }

    fn on_eof(&mut self, conn_id: u64, now: Instant) {
        let Some(mut conn) = self.conns.remove(&conn_id) else {
            return;
        };
        self.servers[conn.server].open_conns = self.servers[conn.server].open_conns.saturating_sub(1);
        let unexpected = conn.session.on_eof().is_some();
        let had_work = !conn.in_flight.is_empty() || !matches!(conn.state, ConnState::Ready { .. });
        if unexpected && had_work {
            self.servers[conn.server].on_failure(now, false);
        }
        let code = spop_error(StatusCode::IO);
        for ((stream_id, _), call) in conn.in_flight {
            self.finish_call(call, Err(code), stream_id);
        }
        self.dispatch(now);
    }

    fn on_health(&mut self, server_idx: usize, ok: bool, now: Instant) {
        let Some(health) = self.config.health else {
            return;
        };
        let Some(srv) = self.servers.get_mut(server_idx) else {
            return;
        };
        if ok {
            srv.health_fail = 0;
            srv.health_ok = srv.health_ok.saturating_add(1);
            if !srv.healthy && srv.health_ok >= health.rise {
                srv.healthy = true;
                srv.on_success();
            }
        } else {
            srv.health_ok = 0;
            srv.health_fail = srv.health_fail.saturating_add(1);
            if srv.healthy && srv.health_fail >= health.fall {
                srv.healthy = false;
            }
        }
        self.dispatch(now);
    }

    fn on_tick(&mut self, now: Instant) {
        // 1. Handshake / connect timeouts (`timeout hello`).
        let expired_hello: Vec<u64> = self
            .conns
            .iter()
            .filter_map(|(&id, c)| match c.state {
                ConnState::Connecting { deadline } | ConnState::Handshaking { deadline } if now >= deadline => Some(id),
                _ => None,
            })
            .collect();
        for conn_id in expired_hello {
            self.remove_conn(conn_id, spop_error(StatusCode::TIMEOUT), true, true, now);
        }

        // 2. `timeout processing` of the frames on their way.
        let mut late: Vec<u64> = Vec::new();
        while let Some(&(deadline, conn_id, key)) = self.deadlines.front() {
            let conn = self.conns.get_mut(&conn_id).filter(|c| c.in_flight.contains_key(&key));
            if conn.is_some() && now < deadline {
                break;
            }
            self.deadlines.pop_front();
            let Some(conn) = conn else { continue }; // answered
            conn.session.cancel(key.0, key.1);
            conn.consec_timeouts = conn.consec_timeouts.saturating_add(1);
            let call = conn.in_flight.remove(&key);
            if conn.in_flight.is_empty() {
                conn.idle_since.get_or_insert(now);
            }
            if !late.contains(&conn_id) {
                late.push(conn_id);
            }
            if let Some(call) = call {
                self.finish_call(call, Err(ERR_TIMEOUT), key.0);
            }
        }
        for conn_id in late {
            let Some(conn) = self.conns.get(&conn_id) else { continue };
            // An agent that says nothing may not even read: what is written to it would pile up here. And
            // one that takes a question at a time is still busy with the one that is too late.
            let silent = conn.consec_timeouts >= SILENT_THRESHOLD;
            if silent || matches!(conn.state, ConnState::Ready { pipelining: false, .. }) {
                // The next question gets a new connection. The server is avoided only if there is another.
                self.remove_conn(conn_id, ERR_TIMEOUT, silent && self.servers.len() > 1, true, now);
            }
        }

        // 3. `timeout idle` on quiet Ready connections.
        let idle_timeout = self.config.idle_timeout;
        let idle_conns: Vec<u64> = self
            .conns
            .iter()
            .filter_map(|(&id, c)| {
                let since = c.idle_since?;
                (matches!(c.state, ConnState::Ready { .. })
                    && c.in_flight.is_empty()
                    && now.saturating_duration_since(since) >= idle_timeout)
                    .then_some(id)
            })
            .collect();
        for conn_id in idle_conns {
            if let Some(conn) = self.conns.get_mut(&conn_id) {
                let bytes = conn.session.disconnect(StatusCode::NORMAL, "idle timeout");
                conn.send_raw(bytes);
            }
            self.remove_conn(conn_id, spop_error(StatusCode::IO), false, false, now);
        }

        // 4. Waiting queue deadlines, then try dispatching newly eligible servers or freed slots.
        self.prune_waiting(now);
        self.dispatch(now);
    }

    fn dispatch(&mut self, now: Instant) {
        self.prune_waiting(now);
        while !self.waiting.is_empty() {
            let Some(conn_id) = self.pick_connection(now) else {
                // If no server can possibly accept before waiting questions time out, fail fast.
                if !self.has_any_active_or_eligible(now) {
                    let earliest = self
                        .servers
                        .iter()
                        .filter(|s| s.healthy)
                        .filter_map(|s| s.retry_after)
                        .min();
                    let all_timeout = self.servers.iter().any(|s| s.healthy)
                        && self.servers.iter().filter(|s| s.healthy).all(|s| s.last_fail_timeout);
                    let code = if all_timeout {
                        ERR_TIMEOUT
                    } else {
                        spop_error(StatusCode::IO)
                    };
                    while let Some(front) = self.waiting.front() {
                        if earliest.is_none_or(|at| at >= front.deadline) {
                            let call = self.waiting.pop_front().expect("checked front");
                            self.finish_call(call, Err(code), 0);
                        } else {
                            break;
                        }
                    }
                }
                break;
            };

            let call = self.waiting.pop_front().expect("waiting not empty");
            if !call.reply.is_wanted() {
                continue;
            }
            if now >= call.deadline {
                self.finish_call(call, Err(ERR_TIMEOUT), 0);
                continue;
            }
            let stream_id = self.alloc_stream_id();
            let frame_id = 1;
            let sent = match self.conns.get_mut(&conn_id) {
                Some(conn) => conn.session.notify(stream_id, frame_id, &call.messages),
                None => {
                    self.waiting.push_front(call);
                    continue;
                }
            };
            match sent {
                Ok(bytes) => {
                    let conn = self.conns.get_mut(&conn_id).expect("conn exists");
                    conn.send_raw(bytes);
                    conn.idle_since = None;
                    let deadline = call.deadline;
                    conn.in_flight.insert((stream_id, frame_id), call);
                    self.remember_deadline(deadline, conn_id, (stream_id, frame_id));
                }
                Err(SessionError::FrameTooBig { .. }) => {
                    self.finish_call(call, Err(ERR_TOO_BIG), stream_id);
                }
                Err(SessionError::Encode(_)) => {
                    self.finish_call(call, Err(ERR_UNKNOWN), stream_id);
                }
                Err(_) => {
                    self.waiting.push_front(call);
                    break;
                }
            }
        }
    }

    fn remember_deadline(&mut self, deadline: Instant, conn_id: u64, key: (u64, u64)) {
        self.deadlines.push_back((deadline, conn_id, key));
        let on_their_way: usize = self.conns.values().map(|c| c.in_flight.len()).sum();
        if self.deadlines.len() > 64 + 2 * on_their_way {
            let conns = &self.conns;
            self.deadlines.retain(|(_, id, key)| conns.get(id).is_some_and(|c| c.in_flight.contains_key(key)));
        }
    }

    /// Selects a `Ready` connection with free capacity in round-robin order over eligible servers,
    /// opening new connections up to `max_conns_per_server` when needed.
    fn pick_connection(&mut self, now: Instant) -> Option<u64> {
        let n = self.servers.len();
        if n == 0 {
            return None;
        }
        // First pass: check round-robin server; if it has a ready connection with room, take it.
        // If a server is cold (0 connections), kick off at most one connect per waiting question
        // while still falling through to any already-ready peer so a slow peer never stalls callers.
        let mut opened_cold = 0usize;
        for step in 0..n {
            let idx = (self.rr + step) % n;
            if !self.servers[idx].eligible(now) {
                continue;
            }
            if let Some(conn_id) = self.ready_conn_for(idx) {
                self.rr = (idx + 1) % n;
                return Some(conn_id);
            }
            if self.servers[idx].open_conns == 0 && opened_cold < self.waiting.len() {
                self.open_conn(idx, now);
                opened_cold += 1;
            }
        }
        if opened_cold > 0 {
            return None;
        }
        // No ready connection had free room: scale out another connection only when the waiting
        // queue exceeds what already-connecting sockets are expected to absorb.
        let per_conn_cap = if self.config.pipelining {
            self.config.max_waiting_frames
        } else {
            1
        };
        let connecting_cap = self.total_connecting().saturating_mul(per_conn_cap);
        if self.waiting.len() <= connecting_cap {
            return None;
        }
        for step in 0..n {
            let idx = (self.rr + step) % n;
            if !self.servers[idx].eligible(now) {
                continue;
            }
            if self.servers[idx].open_conns < self.config.max_conns_per_server
                && self.connecting_count(idx) < MAX_CONNECTING_PER_SERVER
            {
                self.open_conn(idx, now);
                self.rr = (idx + 1) % n;
                break;
            }
        }
        None
    }

    fn total_connecting(&self) -> usize {
        self.conns
            .values()
            .filter(|c| matches!(c.state, ConnState::Connecting { .. } | ConnState::Handshaking { .. }))
            .count()
    }

    fn ready_conn_for(&self, server_idx: usize) -> Option<u64> {
        self.conns
            .values()
            .filter(|c| c.server == server_idx && c.has_room())
            .min_by_key(|c| (c.in_flight.len(), c.id))
            .map(|c| c.id)
    }

    fn connecting_count(&self, server_idx: usize) -> usize {
        self.conns
            .values()
            .filter(|c| {
                c.server == server_idx
                    && matches!(c.state, ConnState::Connecting { .. } | ConnState::Handshaking { .. })
            })
            .count()
    }

    fn open_conn(&mut self, server_idx: usize, now: Instant) {
        let cfg = ClientConfig {
            max_frame_size: self.config.max_frame_size,
            pipelining: self.config.pipelining,
            healthcheck: false,
            engine_id: Some(self.engine_id.clone()),
            max_outstanding: self.config.max_waiting_frames,
            timeouts: Timeouts {
                hello: Some(self.config.hello_timeout),
                idle: Some(self.config.idle_timeout),
                processing: Some(self.config.processing_timeout),
            },
        };
        let Ok(mut session) = ClientSession::new(cfg) else {
            return;
        };
        let hello_bytes = session.take_outbound();
        let conn_id = self.next_conn_id;
        self.next_conn_id = self.next_conn_id.wrapping_add(1).max(1);
        let deadline = now + self.config.hello_timeout;
        let addr = self.servers[server_idx].addr.clone();
        self.servers[server_idx].open_conns += 1;
        self.conns.insert(
            conn_id,
            Conn {
                id: conn_id,
                server: server_idx,
                state: ConnState::Connecting { deadline },
                session,
                write_tx: None,
                in_flight: HashMap::new(),
                idle_since: None,
                consec_timeouts: 0,
            },
        );
        spawn_connection(
            conn_id,
            addr,
            hello_bytes,
            self.config.hello_timeout,
            self.engine_tx.clone(),
            Rc::clone(&self.handles),
        );
    }

    fn remove_conn(&mut self, conn_id: u64, fail_code: u32, record_failure: bool, force_close: bool, now: Instant) {
        let Some(conn) = self.conns.remove(&conn_id) else {
            return;
        };
        self.servers[conn.server].open_conns = self.servers[conn.server].open_conns.saturating_sub(1);
        if record_failure {
            let timed_out = fail_code == ERR_TIMEOUT || fail_code == spop_error(StatusCode::TIMEOUT);
            self.servers[conn.server].on_failure(now, timed_out);
        }
        // Dropping `write_tx` lets the writer flush any queued HAPROXY-DISCONNECT before closing.
        // `force_close` aborts stalled sockets immediately (e.g. hello timeout or silent peer).
        drop(conn.write_tx);
        if force_close {
            if let Some(handle) = self.handles.borrow_mut().remove(&conn_id) {
                handle.end();
            }
        } else {
            // An agent that does not read would keep the socket for ever.
            let handles = Rc::clone(&self.handles);
            rt::spawn(async move {
                rt::sleep(FAREWELL).await;
                if let Some(handle) = handles.borrow_mut().remove(&conn_id) {
                    handle.end();
                }
            });
        }
        for ((stream_id, _), call) in conn.in_flight {
            self.finish_call(call, Err(fail_code), stream_id);
        }
    }

    /// Ends the questions whose time is up. All have the same time, so the oldest is at the front, and
    /// the work does not grow with the number of those behind it: with an agent that hangs there are
    /// thousands. (One that nobody waits for any more is left out when its turn comes.)
    fn prune_waiting(&mut self, now: Instant) {
        while let Some(front) = self.waiting.front() {
            let expired = now >= front.deadline;
            if !expired && front.reply.is_wanted() {
                return;
            }
            let Some(call) = self.waiting.pop_front() else { return };
            // (Also if the one who asked has looked at the clock first: it counts, and it is in the log.)
            if expired {
                self.finish_call(call, Err(ERR_TIMEOUT), 0);
            }
        }
    }

    fn fail_waiting(&mut self, code: u32) {
        while let Some(call) = self.waiting.pop_front() {
            if call.reply.is_wanted() {
                self.finish_call(call, Err(code), 0);
            }
        }
    }

    fn has_any_active_or_eligible(&self, now: Instant) -> bool {
        !self.conns.is_empty() || self.servers.iter().any(|s| s.eligible(now))
    }

    fn alloc_stream_id(&mut self) -> u64 {
        let id = self.next_stream_id;
        self.next_stream_id = self.next_stream_id.wrapping_add(1).max(1);
        id
    }

    fn finish_call(&mut self, call: PendingCall, outcome: Result<Vec<uniproxy_spoe::Action>, u32>, stream_id: u64) {
        let process_ms = elapsed_ms(call.started);
        self.nb_processed += 1;
        let status = match &outcome {
            Ok(_) => 0,
            Err(code) => {
                self.nb_errors += 1;
                *code
            }
        };
        if let Some(log) = &self.config.log
            && (status != 0 || !self.config.dontlog_normal)
        {
            let (kind, target) = call.call.label();
            let line = format!(
                "SPOE: [{}] <{kind}:{target}> sid={stream_id} st={status} {process_ms} {}/{}",
                self.config.name, self.nb_errors, self.nb_processed
            );
            log(status != 0, &line);
        }
        call.reply.send(AgentAnswer { outcome, process_ms });
    }

    fn next_deadline(&self, now: Instant) -> Option<Instant> {
        let mut earliest: Option<Instant> = None;
        let mut consider = |t: Instant| {
            earliest = Some(match earliest {
                Some(cur) => cur.min(t),
                None => t,
            });
        };
        if let Some(&(deadline, ..)) = self.deadlines.front() {
            consider(deadline);
        }
        // (The oldest one: see `prune_waiting`.)
        if let Some(call) = self.waiting.front() {
            consider(call.deadline);
        }
        for conn in self.conns.values() {
            match conn.state {
                ConnState::Connecting { deadline } | ConnState::Handshaking { deadline } => consider(deadline),
                ConnState::Ready { .. } => {
                    if conn.in_flight.is_empty()
                        && let Some(since) = conn.idle_since
                    {
                        consider(since + self.config.idle_timeout);
                    }
                }
            }
        }
        if !self.waiting.is_empty() {
            for srv in &self.servers {
                if srv.healthy
                    && let Some(at) = srv.retry_after
                    && at > now
                {
                    consider(at);
                }
            }
        }
        earliest
    }

    fn shutdown(&mut self) {
        self.stopped.store(true, Ordering::Release);
        let ids: Vec<u64> = self.conns.keys().copied().collect();
        for conn_id in ids {
            if let Some(conn) = self.conns.get_mut(&conn_id) {
                let bytes = conn.session.disconnect(StatusCode::NORMAL, "shutdown");
                conn.send_raw(bytes);
            }
            self.remove_conn(conn_id, spop_error(StatusCode::IO), false, true, Instant::now());
        }
        self.fail_waiting(spop_error(StatusCode::IO));
    }
}

/// Unique engine identifier sent in `HAPROXY-HELLO` (`engine-id`), formatted as a UUID.
fn make_engine_id() -> String {
    let mut b = [0u8; 16];
    let _ = getrandom::fill(&mut b);
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}
