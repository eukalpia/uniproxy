//! Active health checks (HAProxy `check.c`, `tcpcheck.c`; subset, see docs/parity-status.yaml).
//!
//! One task per server, all on the thread that calls [`run_checks`]. A check is a TCP
//! connect (optionally over TLS), then one probe:
//! - [`Probe::Connect`]: the connect is the whole check;
//! - [`Probe::Http`]: `GET path`, then the `expect` rules (default: status 2xx/3xx);
//! - [`Probe::Sequence`]: tcp-check `send`/`expect` steps (also the `redis` and `smtp` kinds);
//! - [`Probe::Protocol`]: a wire check of `mysql`, `pgsql`, `ldap`, `ssl_hello` (see `protocols`).
//!
//! State follows HAProxy's health counter: it runs from 0 to `rise + fall - 1`; a server is UP
//! while the counter is at least `rise`. A failure takes it down one step; reaching the bottom
//! sets DOWN and the counter to 0. Successes count up the same way. `init-state` sets the
//! counter and the state before the first check. Intervals: `every` when stable, `fastinter`
//! while a transition is pending, `downinter` while DOWN at 0.
//!
//! Every read is bounded in bytes ([`READ_LIMIT`]) and time (the check timeout).

use std::cell::Cell;
use std::sync::Arc;
use std::time::Duration;

use regex::bytes::Regex;
use uniproxy_config::model::{
    AgentCheck, ExpectOpts, HttpRule, HttpTest, InitState, ObserveMode, OnError, Pattern, PatternHow,
};
use uniproxy_rt::{self as rt};

use crate::lb::{AdminState, Pool, Server};
use crate::upstream::{ServerTls, Upstream};

pub mod protocols;
mod agent_check;
mod compile;
mod fcgi_exchange;
mod fmt;
mod h2_exchange;
mod request;
mod vars;
pub use fmt::Fmt;
pub use uniproxy_rules::Vars;
pub use vars::{Action, CheckCtx};
use compile::compile_rule;
mod http_probe;
mod per_server;
mod target;
pub use per_server::{Checks, ChecksBuilder};
pub use http_probe::http_expect_ok;
use agent_check::agent_loop;
use http_probe::{contains, http_exchange, http_verdict, run_steps};
use protocols::Protocol;
use uniproxy_rt::note;

/// Most bytes one check reads from a backend for an expect (HAProxy-like bound, 16 KiB).
pub const READ_LIMIT: usize = 16 * 1024;
/// Most bytes of response headers a HTTP check accepts before giving up.
const HEAD_LIMIT: usize = 16 * 1024;

/// How far a health check goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckLayer {
    /// The connection is the check.
    Four = 4,
    /// Something is asked and the answer judged: HTTP, `tcp-check` steps, MySQL and the like.
    Seven = 7,
}

impl CheckLayer {
    fn of(probe: &Probe) -> CheckLayer {
        match probe {
            Probe::Connect => CheckLayer::Four,
            _ => CheckLayer::Seven,
        }
    }

    pub(crate) fn from_u8(layer: u8) -> Option<CheckLayer> {
        [CheckLayer::Four, CheckLayer::Seven].into_iter().find(|l| *l as u8 == layer)
    }
}

/// Check timing, thresholds and what a check sends and expects.
#[derive(Debug, Clone)]
pub struct CheckParams {
    pub every: Duration,
    pub timeout: Duration,
    pub rise: u32,
    pub fall: u32,
    /// HAProxy `fastinter`; `None` — `every`.
    pub fastinter: Option<Duration>,
    /// HAProxy `downinter`; `None` — `every`.
    pub downinter: Option<Duration>,
    pub init_state: InitState,
    /// HAProxy `option log-health-checks`: log each check failure and recovery.
    pub log_checks: bool,
    pub probe: Probe,
    /// `health.agent`: a second check on the agent port, run on its own interval.
    pub agent: Option<AgentCheck>,
    /// `health.sni`: TLS name for the check connection (HAProxy `check_sni`); needs TLS to the server.
    pub sni: Option<String>,
    /// `health.port` / `health.addr`: where checks connect instead of the server (HAProxy `port`, `addr`).
    pub port: Option<u16>,
    pub addr: Option<std::net::IpAddr>,
    /// `health.tls` (HAProxy `check-ssl`, `no-check-ssl`); `None`: as the traffic, see `target.rs`.
    pub tls: Option<bool>,
    /// `health.send_proxy` (HAProxy `check-send-proxy`); `None`: as the traffic, see `target.rs`.
    pub send_proxy: Option<bool>,
    /// TLS for the checks of a server that has none itself: the route's `backend_tls` with the
    /// server's name.
    pub own_tls: Option<ServerTls>,
    /// Passive observation (HAProxy `observe`), error threshold and action.
    pub observe: Option<ObserveMode>,
    pub error_limit: u32,
    pub on_error: OnError,
}

impl CheckParams {
    /// Whether the checks go to another address or port than the traffic.
    pub fn is_moved(&self) -> bool {
        self.port.is_some() || self.addr.is_some()
    }
}

/// What a check does after the connect.
#[derive(Debug, Clone)]
pub enum Probe {
    Connect,
    Http(Arc<HttpProbe>),
    Sequence(Arc<[Step]>),
    Protocol(Arc<Protocol>),
    /// gRPC health over HTTP/2.
    Grpc(Arc<GrpcProbe>),
}

/// The gRPC health check: `grpc.health.v1.Health/Check` for `service` (empty: the whole server).
#[derive(Debug, Clone)]
pub struct GrpcProbe {
    pub service: String,
}

/// One tcp-check step, compiled for matching.
#[derive(Debug, Clone)]
pub enum Step {
    Send(Vec<u8>),
    /// `send-lf`: a format, sent as it renders.
    SendFmt(Fmt),
    /// `send-binary-lf`: a format whose text is hex digits.
    SendBinaryFmt(Fmt),
    /// With the comment for the reason, when nothing of the kind comes, and the options that
    /// decide how the expect ends.
    Expect(Want, Option<String>, ExpectOpts),
    /// `set-var` and `unset-var`.
    Var(Action),
}

/// The body of an HTTP check request.
#[derive(Debug, Clone)]
pub enum Body {
    Text(Vec<u8>),
    Fmt(Fmt),
}

/// What an `expect` step waits for in the reply to the last `send`.
#[derive(Debug, Clone)]
pub enum Want {
    /// Substring of the reply. An empty needle matches at once.
    Bytes(Vec<u8>),
    /// Regular expression over the reply. `None`: the pattern did not compile, never matches.
    Regex(Option<Regex>),
    /// It is not in the reply.
    Not(Box<Want>),
}

impl Want {
    /// Whether `window` (the reply so far) has it; for [`Want::Not`], whether it does not.
    pub fn matches(&self, window: &[u8]) -> bool {
        match self {
            Want::Bytes(needle) => contains(window, needle),
            Want::Regex(re) => re.as_ref().is_some_and(|re| re.is_match(window)),
            Want::Not(want) => !want.matches(window),
        }
    }
}

/// HTTP check: the request and the compiled `expect` rules.
#[derive(Debug, Clone)]
pub struct HttpProbe {
    pub method: String,
    pub path: String,
    /// `Host:` value, a format; `None` — the TLS name when there is one, else the server address.
    pub host: Option<Fmt>,
    /// Extra request headers (`health.headers`), as formats.
    pub headers: Vec<(String, Fmt)>,
    /// `health.path_fmt`: the request path as a format. Used instead of `path`.
    pub path_fmt: Option<Fmt>,
    /// `health.body` or `health.body_fmt`.
    pub body: Option<Body>,
    /// `health.vars`: variable actions run before the request is built.
    pub pre: Vec<Action>,
    /// `health.send_state`: the `X-Haproxy-Server-State` header with the server's state.
    pub send_state: bool,
    /// `health.h2`: the request goes over HTTP/2 (h2c, or h2 by ALPN with TLS).
    pub h2: bool,
    /// The FastCGI application the check runs (see `fcgi_exchange`), when the route has one.
    pub fcgi: Option<uniproxy_config::model::FcgiCheck>,
    rules: Vec<Rule>,
    /// HAProxy `disable-on-404`: a 404 drains the server instead of failing the check.
    pub disable_on_404: bool,
}

#[derive(Debug, Clone)]
struct Rule {
    negate: bool,
    test: Test,
    comment: Option<String>,
    opts: ExpectOpts,
}

#[derive(Debug, Clone)]
enum Test {
    Status(Vec<(u16, u16)>),
    RStatus(Option<Regex>),
    Bytes(Vec<u8>),
    RString(Option<Regex>),
    Header { name: Like, value: Option<Like>, whole: bool },
}

/// A [`Pattern`], compiled.
#[derive(Debug, Clone)]
enum Like {
    Text(PatternHow, String),
    /// `None`: the pattern did not compile, never matches.
    Regex(Option<Regex>),
}

impl HttpProbe {
    pub fn new(path: &str, rules: &[HttpRule], disable_on_404: bool) -> HttpProbe {
        HttpProbe {
            method: "GET".into(),
            path: path.to_string(),
            host: None,
            headers: Vec::new(),
            path_fmt: None,
            body: None,
            pre: Vec::new(),
            send_state: false,
            h2: false,
            fcgi: None,
            rules: rules.iter().map(compile_rule).collect(),
            disable_on_404,
        }
    }
}

/// The value of `X-Haproxy-Server-State` (HAProxy `httpchk_build_status_header`): the state with
/// its counter, the address, the port and the server's name. HAProxy's node, weight and
/// connection counts are not in it.
fn state_header(server: &Server, p: &CheckParams, (up, health): (bool, u32)) -> String {
    let full = p.rise + p.fall.max(1) - 1;
    let state = match (up, health) {
        (true, h) if h == full => "UP".to_string(),
        (true, h) => format!("UP {}/{}", h.saturating_sub(p.rise) + 1, p.fall),
        (false, 0) => "DOWN".to_string(),
        (false, h) => format!("DOWN {h}/{}", p.rise),
    };
    let (address, port) = match server.addr() {
        uniproxy_addr::Addr::Ip(sa) => (sa.ip().to_string(), sa.port().to_string()),
        other => (other.to_string(), String::new()),
    };
    format!("{state}; address={address}; port={port}; name={}", server.name())
}

/// Health state before the first check: `(up, counter)`.
pub fn initial_state(init: InitState, rise: u32, fall: u32) -> (bool, u32) {
    let full = rise + fall.max(1) - 1;
    match init {
        InitState::Up => (true, rise),
        InitState::FullyUp => (true, full),
        InitState::Down => (false, rise.saturating_sub(1)),
        InitState::FullyDown => (false, 0),
    }
}

/// Time until the next check, from the state after the last one (HAProxy `srv_getinter`).
pub fn next_interval(p: &CheckParams, up: bool, health: u32) -> Duration {
    let full = p.rise + p.fall.max(1) - 1;
    if up && health == full {
        p.every
    } else if !up && health == 0 {
        p.downinter.unwrap_or(p.every)
    } else {
        p.fastinter.unwrap_or(p.every)
    }
}

/// Counter after a check result, and whether the state flips: `(up, counter, changed)`.
pub fn step_state(up: bool, health: u32, rise: u32, fall: u32, ok: bool) -> (bool, u32, bool) {
    let full = rise + fall.max(1) - 1;
    if ok {
        let health = (health + 1).min(full);
        if !up && health >= rise {
            return (true, full, true);
        }
        (up, health, false)
    } else {
        let health = health.saturating_sub(1);
        if up && health < rise {
            return (false, 0, true);
        }
        (up, health, false)
    }
}

/// HAProxy's `status: n/m UP|DOWN` part of a check log line.
fn status_part(health: u32, rise: u32, fall: u32) -> String {
    let up = health >= rise;
    let (n, m) = if up { (health - rise + 1, fall) } else { (health, rise) };
    format!("status: {n}/{m} {}", if up { "UP" } else { "DOWN" })
}

/// Log line for a failed check (`option log-health-checks`).
pub fn failure_line(addr: &str, reason: &str, took: Duration, health: u32, rise: u32, fall: u32) -> String {
    format!(
        "Health check for server {addr} failed, reason: {reason}, check duration: {}ms, {}",
        took.as_millis(),
        status_part(health, rise, fall)
    )
}

/// Log line for a successful check after failures (`option log-health-checks`).
pub fn success_line(addr: &str, took: Duration, health: u32, rise: u32, fall: u32) -> String {
    format!(
        "Health check for server {addr} succeeded, reason: passed, check duration: {}ms, {}",
        took.as_millis(),
        status_part(health, rise, fall)
    )
}

/// Runs the checks of the servers of `pool` forever. Spawn it with `rt::spawn`.
pub async fn run_checks(pool: Arc<Pool>, checks: Checks) {
    let servers = pool.servers();
    let n = servers.len().max(1) as u32;
    for (i, server) in servers.iter().enumerate() {
        if let Some(params) = checks.of(i) {
            check_server(server, params, params.every * i as u32 / n);
        }
    }
}

/// Checks `server` from now on, on this thread, for as long as it is in its pool. The first check
/// comes after `delay`.
pub fn check_server(server: &Arc<Server>, params: &CheckParams, delay: Duration) {
    if server.is_tracking() {
        return; // its state comes from the other one: no check, no agent
    }
    let (init_up, _) = initial_state(params.init_state, params.rise, params.fall);
    server.begin(init_up, CheckLayer::of(&params.probe));
    server.passive().configure(params.observe, params.error_limit, params.on_error);
    let (server, params) = (server.clone(), params.clone());
    if let Some(agent) = params.agent.clone() {
        server.set_agent_configured();
        let server = server.clone();
        let timeout = params.timeout;
        rt::spawn(async move {
            rt::sleep(delay).await;
            agent_loop(server, agent, timeout).await;
        });
    }
    rt::spawn(async move {
        rt::sleep(delay).await;
        check_loop(server, params).await;
    });
}

async fn check_loop(server: Arc<Server>, p: CheckParams) {
    let (mut up, mut health) = initial_state(p.init_state, p.rise, p.fall);
    let mut last_failure: Option<String> = None;
    // Set when a 404 drained the server, so only that drain is undone (not an operator's).
    let mut drained_by_check = false;
    let mut due = rt::now();
    loop {
        sleep_until_or_passive(&server, due).await;
        if server.is_gone() {
            return;
        }
        let started = rt::now();
        let action = server.passive().take_pending();
        if !server.checks_enabled() || !server.is_placed() {
            // Disabled checks (runtime API), maintenance, or no address yet: keep the last state.
            due = started + p.every;
            continue;
        }
        // Passive errors from live traffic, queued by the proxy (HAProxy on-error). They bring
        // the next check nearer, to `fastinter`, and never put it off.
        if let Some(action) = action {
            match action {
                OnError::FastInter => {}
                OnError::FailCheck => {
                    apply_result(&server, &p, &mut up, &mut health, false, "passive error");
                }
                OnError::SuddenDeath => {
                    // One more failed check marks the server down.
                    if up {
                        server.check_failed();
                        health = p.rise;
                    }
                }
                OnError::MarkDown => {
                    if up {
                        up = false;
                        health = 0;
                        server.check_failed();
                        server.set_up(false);
                        note!("Server {} is DOWN, reason: passive error (mark-down)", server.name());
                    }
                }
            }
            due = p.fastinter.map_or(due, |f| due.min(started + f));
            continue;
        }
        // Boxed: the connect/TLS state is large (about 5 KiB) and lives only during a check;
        // inline it would stay in every sleeping task (one per server, 500 sites = 2.5 MB).
        let result = Box::pin(check_once(&server, &p, (up, health))).await;
        let took = rt::now().saturating_duration_since(started);
        match &result {
            Ok(Outcome::Drain) if server.admin_state() == AdminState::Ready => {
                server.set_admin_state(AdminState::Drain);
                drained_by_check = true;
            }
            Ok(Outcome::Pass) if drained_by_check => {
                if server.admin_state() == AdminState::Drain {
                    server.set_admin_state(AdminState::Ready);
                }
                drained_by_check = false;
            }
            _ => {}
        }
        let (ok, why) = match &result {
            Ok(_) => (true, "passed"),
            Err(why) => (false, why.as_str()),
        };
        apply_result(&server, &p, &mut up, &mut health, ok, why);
        if p.log_checks {
            match &result {
                Err(why) if last_failure.as_deref() != Some(why.as_str()) => {
                    note!("{}", failure_line(server.name(), why, took, health, p.rise, p.fall));
                    last_failure = Some(why.clone());
                }
                Ok(_) if last_failure.is_some() => {
                    note!("{}", success_line(server.name(), took, health, p.rise, p.fall));
                    last_failure = None;
                }
                _ => {}
            }
        }
        // Fixed cadence from the start of the check: a slow check does not push the next one later.
        due = started + next_interval(&p, up, health);
    }
}

/// Sleeps until `until`, or earlier when live traffic queues a passive action (polled every
/// 25 ms, only for servers that are observed).
async fn sleep_until_or_passive(server: &Server, until: std::time::Instant) {
    if !server.passive().enabled() {
        return rt::sleep_until(until).await;
    }
    loop {
        if server.passive().has_pending() {
            return;
        }
        let now = rt::now();
        if now >= until {
            return;
        }
        rt::sleep_until(until.min(now + Duration::from_millis(25))).await;
    }
}

/// Feeds one result (a check, or a passive failure) into the counter and logs a state change.
fn apply_result(server: &Server, p: &CheckParams, up: &mut bool, health: &mut u32, ok: bool, why: &str) {
    if !ok && *health > 0 {
        server.check_failed();
    }
    let (new_up, new_health, changed) = step_state(*up, *health, p.rise, p.fall, ok);
    *up = new_up;
    *health = new_health;
    if changed {
        server.set_up(new_up);
        if new_up {
            note!("Server {} is UP", server.name());
        } else {
            note!("Server {} is DOWN, reason: {why}", server.name());
        }
    }
}

/// Adds a rule's `comment` to a failure reason, as HAProxy's tcpcheck.c does.
pub(super) fn with_comment(reason: String, comment: Option<&str>) -> String {
    match comment {
        Some(c) => format!("{reason} comment: {c}"),
        None => reason,
    }
}

/// The verdict on an HTTP reply: the expect rules, and a 404 that drains with `disable-on-404`.
fn judge_http(h: &HttpProbe, status: u16, headers: &[(String, String)], body: &[u8]) -> Result<Outcome, String> {
    if status == 404 && h.disable_on_404 {
        return Ok(Outcome::Drain);
    }
    http_verdict(h, status, headers, body)
        .map_err(|comment| with_comment(format!("Layer7 wrong status or expectation (status {status})"), comment))
}

/// Result of a check that passed the connect and the probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Pass,
    /// It passes, but the server is drained: a 404 with `disable-on-404`, or a rule that says so.
    Drain,
}

/// Connect, then the probe. The `Err` text is the reason (HAProxy's `Layer4`/`Layer7` wording).
async fn check_once(server: &Server, p: &CheckParams, state: (bool, u32)) -> Result<Outcome, String> {
    let timeout = p.timeout;
    let mut plan = target::plan(server, p)?;
    let conn = match crate::upstream::connect_first(&plan.addrs, plan.tls.as_ref(), plan.announced.take(), timeout, &Default::default())
        .await
    {
        Ok(c) => {
            server.answered(c.addr);
            c
        }
        Err(e) => {
            server.lost();
            return Err(match e.kind() {
                std::io::ErrorKind::TimedOut => "Layer4 timeout".into(),
                _ => format!("Layer4 connection problem: {e}"),
            });
        }
    };
    match &p.probe {
        Probe::Connect => Ok(Outcome::Pass),
        Probe::Sequence(steps) => {
            let comment = Cell::new(None);
            let run = run_steps(&conn, steps, server.name(), &comment);
            rt::timeout(timeout, run).await.unwrap_or_else(|_| Err(with_comment("Layer7 timeout".into(), comment.get())))
        }
        Probe::Protocol(proto) => match rt::timeout(timeout, protocols::run(&conn, proto)).await {
            Ok(Ok(())) => Ok(Outcome::Pass),
            Ok(Err(e)) => Err(e),
            Err(_) => Err("Layer7 timeout".into()),
        },
        Probe::Http(h) => {
            let state_header = h.send_state.then(|| state_header(server, p, state));
            let built = request::build(h, server, known_as(server, &plan), state_header);
            rt::timeout(timeout, ask_http(&conn, h, &built, plan.tls.is_some())).await.unwrap_or_else(|_| Err(format!("Layer7 timeout after {timeout:?}")))
        }
        Probe::Grpc(g) => {
            let (fields, body) = request::grpc(&g.service, &known_as(server, &plan), scheme(plan.tls.is_some()))?;
            let req = h2_exchange::Request { fields, body: Some(&body) };
            match rt::timeout(timeout, h2_exchange::exchange(&conn, req, READ_LIMIT)).await {
                Ok(Ok(reply)) => request::grpc_verdict(&reply).map(|()| Outcome::Pass),
                Ok(Err(e)) => Err(e),
                Err(_) => Err(format!("Layer7 timeout after {timeout:?}")),
            }
        }
    }
}

/// What a server is called by a check that does not say it: the name in its TLS (servers with
/// virtual hosts look at both), else its address.
fn known_as(server: &Server, plan: &target::Plan) -> String {
    match plan.tls.as_ref().map(|t| &t.name) {
        Some(uniproxy_tls::ServerName::DnsName(n)) => n.as_ref().to_string(),
        _ => server.name().to_string(),
    }
}

fn scheme(tls: bool) -> &'static str {
    if tls { "https" } else { "http" }
}

/// Sends the request of an HTTP check, in the protocol of the server, and judges the answer.
async fn ask_http(conn: &Upstream, h: &HttpProbe, built: &request::Built, tls: bool) -> Result<Outcome, String> {
    if let Some(app) = &h.fcgi {
        if tls {
            return Err("FastCGI check over TLS is not supported: the application speaks plain FastCGI".into());
        }
        let mut headers = vec![("host".to_string(), built.host.clone())];
        headers.extend(built.headers.iter().cloned());
        let a = fcgi_exchange::exchange(conn, app, &h.method, &built.path, &headers).await?;
        return judge_http(h, a.status, &a.headers, &a.body);
    }
    if h.h2 {
        let reply = h2_exchange::exchange(conn, request::http2(h, built, scheme(tls)), READ_LIMIT).await?;
        return judge_http(h, reply.status.unwrap_or(0), &reply.headers, &reply.body);
    }
    let (status, headers, body) = http_exchange(conn, request::http1(h, built), h).await?;
    judge_http(h, status, &headers, &body)
}
