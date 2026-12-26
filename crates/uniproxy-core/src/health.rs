//! Active health checks (HAProxy `check.c`, `tcpcheck.c`; subset, see docs/parity-status.yaml).
//!
//! One task per server, all on the thread that calls [`run_checks`]. A check is a TCP
//! connect (optionally over TLS), then one probe:
//! - [`Probe::Connect`]: the connect is the whole check;
//! - [`Probe::Http`]: `GET path`, then the `expect` rules (default: status 2xx/3xx);
//! - [`Probe::Sequence`]: tcp-check `send`/`expect` steps (also the `redis` and `smtp` kinds);
//! - [`Probe::External`]: no connect, a program does the whole check;
//! - [`Probe::Protocol`]: a wire check of `mysql`, `pgsql`, `ldap`, `ssl_hello` (see `protocols`).
//!
//! State follows HAProxy's health counter: it runs from 0 to `rise + fall - 1`; a server is UP
//! while the counter is at least `rise`. A failure takes it down one step; reaching the bottom
//! sets DOWN and the counter to 0. Successes count up the same way. The counter is on the server
//! (`lb/checked.rs`), where the operator's word moves it too. `init-state` sets the counter and
//! the state before the first check. Intervals: `every` when stable, `fastinter` while a transition
//! is pending, `downinter` while DOWN at 0.
//!
//! Every read is bounded in bytes ([`READ_LIMIT`]) and time (the check timeout).

use std::sync::Arc;
use std::time::Duration;

use regex::bytes::Regex;
use uniproxy_config::model::{
    AgentCheck, ExpectOpts, HttpRule, HttpTest, InitState, ObserveMode, OnError, Pattern, PatternHow, SyslogLevel,
};
use uniproxy_rt::{self as rt};

use crate::lb::{AdminState, Finding, Pool, Server};
use crate::mail::Alert;
use crate::upstream::ServerTls;

pub mod protocols;
pub mod spread;
mod agent_check;
mod compile;
pub mod crowd;
pub mod external;
mod connect;
mod fcgi_exchange;
mod fmt;
mod h2_exchange;
mod links;
mod request;
mod state;
mod vars;
pub use fmt::{Fmt, Sexpr};
pub use uniproxy_rules::Vars;
pub use vars::{Action, CheckCtx};
use compile::compile_rule;
mod http_probe;
mod kept;
mod per_server;
mod target;
mod turns;
mod udp_probe;
pub use per_server::{Checks, ChecksBuilder};
pub use http_probe::http_expect_ok;
pub use udp_probe::UdpProbe;
pub use state::{failure_line, initial_state, next_interval, set_node, step_state, success_line};
use connect::check_once;
use external::ExternalProbe;
use agent_check::agent_loop;
use http_probe::contains;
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
    /// A program has looked.
    Program = 20,
}

impl CheckLayer {
    fn of(probe: &Probe) -> CheckLayer {
        match probe {
            Probe::Connect => CheckLayer::Four,
            Probe::External(_) => CheckLayer::Program,
            _ => CheckLayer::Seven,
        }
    }

    pub(crate) fn from_u8(layer: u8) -> Option<CheckLayer> {
        [CheckLayer::Four, CheckLayer::Seven, CheckLayer::Program].into_iter().find(|l| *l as u8 == layer)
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
    /// `health.socks4` (HAProxy `check-via-socks4`); `Some(false)`: past the proxy of the traffic.
    pub socks4: Option<bool>,
    /// TLS for the checks of a server that has none itself: the route's `backend_tls` with the
    /// server's name.
    pub own_tls: Option<ServerTls>,
    /// Passive observation (HAProxy `observe`), error threshold and action.
    pub observe: Option<ObserveMode>,
    pub error_limit: u32,
    pub on_error: OnError,
    /// The following connections of the check (`health.then`), each a check of its own with the
    /// link's connect values and probe; see `links`. Empty for a check of one connection.
    pub links: Vec<CheckParams>,
    /// The `comment` of this connection when it is a link: added to the reason of its failure.
    pub comment: Option<String>,
    /// What the TLS of this connection offers (`alpn`). Empty: HTTP/2 if the probe speaks it, else
    /// HTTP/1.1.
    pub alpn: Arc<[Vec<u8>]>,
    /// The port as an expression (`connect port <expr>`), if it gives one.
    pub port_expr: Option<Sexpr>,
    /// An HTTP check leaves its connection open for the next one (`check-reuse-pool`).
    pub reuse: bool,
    /// The backend's name in `X-Haproxy-Server-State` (`name=<backend>/<server>`). `None`: the
    /// server's name alone.
    pub backend: Option<String>,
}

impl CheckParams {
    /// Whether the checks go to another address or port than the traffic.
    pub fn is_moved(&self) -> bool {
        self.port.is_some() || self.port_expr.is_some() || self.addr.is_some()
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
    /// A datagram and its answer: there is no connection before it.
    Udp(Arc<UdpProbe>),
    /// A program of the operator.
    External(Arc<ExternalProbe>),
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
    /// The comment of the `Send` after it, for the reason if that fails.
    Comment(String),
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
    /// Regular expression over the reply in hex (`rbinary`): two digits for each byte.
    HexRegex(Option<Regex>),
    /// A format (`string-lf`, or `binary-lf` with `hex`): rendered when its step runs, and then it
    /// is one of the others. It never matches as it stands.
    Fmt { fmt: Fmt, hex: bool },
    /// It is not in the reply.
    Not(Box<Want>),
}

impl Want {
    /// Whether `window` (the reply so far) has it; for [`Want::Not`], whether it does not.
    pub fn matches(&self, window: &[u8]) -> bool {
        match self {
            Want::Bytes(needle) => contains(window, needle),
            Want::Regex(re) => re.as_ref().is_some_and(|re| re.is_match(window)),
            Want::HexRegex(re) => re.as_ref().is_some_and(|re| re.is_match(&hex_of(window))),
            Want::Fmt { .. } => false,
            Want::Not(want) => !want.matches(window),
        }
    }
}

/// The hex form of `bytes`, two lowercase digits each.
fn hex_of(bytes: &[u8]) -> Vec<u8> {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    bytes.iter().flat_map(|b| [DIGITS[usize::from(b >> 4)], DIGITS[usize::from(b & 15)]]).collect()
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
    /// `health.version` is HTTP/1.0: the request line says so. HTTP/1.1 when false.
    pub http10: bool,
    /// `health.host` is empty: the request has no Host header (HAProxy sends none unless `host` is set).
    pub no_host: bool,
    /// For the reason, when the request cannot be sent (`http-check send comment`).
    pub send_comment: Option<String>,
    /// The FastCGI application the check runs (see `fcgi_exchange`), when the route has one.
    pub fcgi: Option<uniproxy_config::model::FcgiCheck>,
    rules: Vec<Rule>,
    /// HAProxy `disable-on-404`: after a 404 the server is stopping, not down.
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
            http10: false,
            no_host: false,
            send_comment: None,
            fcgi: None,
            rules: rules.iter().map(compile_rule).collect(),
            disable_on_404,
        }
    }
}

/// Runs the checks of the servers of `pool` forever. Spawn it with `rt::spawn`.
pub async fn run_checks(pool: Arc<Pool>, checks: Checks) {
    Begun::of(pool, checks).run();
}

/// The servers of a pool in the state that they have until their first check (`init_state`).
pub struct Begun {
    pool: Arc<Pool>,
    checks: Checks,
}

impl Begun {
    /// To be done before the first client is let in: a server that counts as down until it has been
    /// checked must not get one.
    pub fn of(pool: Arc<Pool>, checks: Checks) -> Begun {
        for (i, server) in pool.servers().iter().enumerate() {
            if let Some(params) = checks.of(i) {
                begin(server, params);
            }
        }
        Begun { pool, checks }
    }

    /// Checks the servers from now on, on this thread.
    pub fn run(self) {
        let servers = self.pool.servers();
        let n = servers.len().max(1) as u32;
        // The first checks start within the smallest interval (HAProxy `check.c`), spread evenly.
        let smallest = (0..servers.len()).filter_map(|i| self.checks.of(i)).map(|p| p.every).min();
        let Some(smallest) = smallest else { return };
        let span = spread::first_span(smallest);
        for (i, server) in servers.iter().enumerate() {
            if let Some(params) = self.checks.of(i) {
                go_on(server, params, span * i as u32 / n, self.checks.alert().cloned());
            }
        }
    }
}

/// Checks `server` from now on, on this thread, for as long as it is in its pool. The first check
/// comes after `delay`.
pub fn check_server(server: &Arc<Server>, params: &CheckParams, delay: Duration) {
    check_with_alert(server, params, delay, None);
}

/// As [`check_server`], and the changes of the server's state are mailed with `alert`.
pub fn check_with_alert(server: &Arc<Server>, params: &CheckParams, delay: Duration, alert: Option<Alert>) {
    begin(server, params);
    go_on(server, params, delay, alert);
}

fn begin(server: &Server, params: &CheckParams) {
    if server.is_tracking() {
        return; // its state comes from the other one: no check, no agent
    }
    server.watch(params.rise, params.fall, params.addr, params.port.unwrap_or(0));
    server.begin(initial_state(params.init_state, params.rise, params.fall), params.init_state, CheckLayer::of(&params.probe));
    server.passive().configure(params.observe, params.error_limit, params.on_error);
    if let Some(agent) = &params.agent {
        server.set_agent_configured();
        server.send_checks(|to| (to.agent_addr, to.agent_port) = (agent.addr, Some(agent.port)));
    }
}

fn go_on(server: &Arc<Server>, params: &CheckParams, delay: Duration, alert: Option<Alert>) {
    if server.is_tracking() {
        return;
    }
    let (server, params) = (server.clone(), params.clone());
    if let Some(agent) = params.agent.clone() {
        let server = server.clone();
        let (timeout, way) = (params.timeout, target::way_to(&server, params.socks4 == Some(false)));
        rt::spawn(async move {
            rt::sleep(delay).await;
            let what = format!("the agent check of server {}", server.name());
            rt::keep_running(&what, pause_after(agent.inter), || agent_loop(&server, &agent, timeout, &way)).await;
        });
    }
    rt::spawn(async move {
        server.check_is_due(rt::now() + delay).await;
        let what = format!("the health check of server {}", server.name());
        rt::keep_running(&what, pause_after(params.every), || check_loop(&server, &params, alert.as_ref())).await;
    });
}

/// How long checks rest that have run into a bug of ours: until they would be due, and not less than
/// a second, for the log gets a line each time.
pub(crate) fn pause_after(every: Duration) -> Duration {
    every.max(Duration::from_secs(1))
}

async fn check_loop(server: &Server, p: &CheckParams, alert: Option<&Alert>) {
    let mut last_failure: Option<String> = None;
    let mut kept: Option<Box<kept::Kept>> = None;
    let mut due = rt::now();
    loop {
        sleep_until_or_passive(server, due).await;
        if server.is_gone() {
            return;
        }
        let started = rt::now();
        let action = server.passive().take_pending();
        if !server.checks_enabled() || !server.is_placed() {
            // Disabled checks (runtime API), maintenance, or no address yet: keep the last state.
            kept = None;
            due = started + p.every;
            continue;
        }
        let era = server.era();
        // Passive errors from live traffic, queued by the proxy (HAProxy on-error). They bring
        // the next check nearer, to `fastinter`, and never put it off.
        if let Some(action) = action {
            match action {
                OnError::FastInter => {}
                OnError::FailCheck => {
                    apply_result(server, p, era, Finding::Bad, "passive error", alert);
                }
                OnError::SuddenDeath => server.weaken(),
                OnError::MarkDown => {
                    let was_leaving = is_leaving(server);
                    if server.mark_down() {
                        announce(server, alert, false, was_leaving, "passive error (mark-down)");
                    }
                }
            }
            due = p.fastinter.map_or(due, |f| due.min(started + f));
            continue;
        }
        // Boxed: the connect/TLS state is large (about 5 KiB) and lives only during a check;
        // inline it would stay in every sleeping task (one per server, 500 sites = 2.5 MB).
        let place = crowd::place().await;
        // It begins now: the time in line is none of the server's, and the next one is due that much later.
        let (started, era) = (rt::now(), server.era());
        let result = Box::pin(check_once(server, p, server.health(), &mut kept)).await;
        drop(place);
        let took = rt::now().saturating_duration_since(started);
        let (found, why) = match &result {
            Ok(Outcome::Pass) => (Finding::Good, "passed"),
            Ok(Outcome::Drain) => (Finding::Leaving, "passed"),
            Err(why) => (Finding::Bad, why.as_str()),
        };
        let Some((up, health)) = apply_result(server, p, era, found, why, alert) else {
            due = started + p.every; // or at once, if it is back already
            continue;
        };
        if p.log_checks {
            match &result {
                Err(why) if last_failure.as_deref() != Some(why.as_str()) => {
                    note!("{}", failure_line(server.name(), why, took, health, p.rise, p.fall));
                    report_check(alert, server, |name| failure_line(name, why, took, health, p.rise, p.fall));
                    last_failure = Some(why.clone());
                }
                Ok(_) if last_failure.is_some() => {
                    note!("{}", success_line(server.name(), took, health, p.rise, p.fall));
                    report_check(alert, server, |name| success_line(name, took, health, p.rise, p.fall));
                    last_failure = None;
                }
                _ => {}
            }
        }
        // Fixed cadence from the start of the check: a slow check does not push the next one later.
        due = started + spread::jitter(next_interval(p, up, health));
    }
}

/// Sleeps until `until`, or earlier when the server has come back, or when live traffic queues a passive
/// action (polled every 25 ms, only for servers that are observed).
async fn sleep_until_or_passive(server: &Server, until: std::time::Instant) {
    if !server.passive().enabled() {
        return server.check_is_due(until).await;
    }
    loop {
        if server.passive().has_pending() {
            return;
        }
        let now = rt::now();
        if now >= until {
            return;
        }
        let nap = until.min(now + Duration::from_millis(25));
        server.check_is_due(nap).await;
        if rt::now() < nap {
            return; // asked for, not slept through
        }
    }
}

/// Feeds one result (a check that began in `era`, or a passive failure) into the counter and logs a state
/// change. Returns the state after it; `None` if it does not count.
fn apply_result(server: &Server, p: &CheckParams, era: u32, found: Finding, why: &str, alert: Option<&Alert>) -> Option<(bool, u32)> {
    let was_leaving = is_leaving(server);
    let counted = server.count(found, era)?;
    let (status, result) = check_codes(&p.probe, found != Finding::Bad, why);
    server.record_check(status, result);
    if counted.changed {
        announce(server, alert, counted.up, was_leaving, why);
    }
    Some((counted.up, counted.health))
}

/// The `HCHK_STATUS_*` and `CHK_RES_*` codes HAProxy shows for a check that passed or failed, from
/// the layer of the check: L4 for a connection, L7 for a request and its answer; of a program it is known
/// `why` it failed.
fn check_codes(probe: &Probe, ok: bool, why: &str) -> (u8, u8) {
    const L4OK: u8 = 6;
    const L4CON: u8 = 8;
    const L7OKD: u8 = 15;
    const L7STS: u8 = 17;
    const PROCERR: u8 = 18;
    const PROCTOUT: u8 = 19;
    const PROCOK: u8 = 20;
    const FAILED: u8 = 2;
    const PASSED: u8 = 3;
    match (CheckLayer::of(probe), ok) {
        (CheckLayer::Four, true) => (L4OK, PASSED),
        (CheckLayer::Four, false) => (L4CON, FAILED),
        (CheckLayer::Seven, true) => (L7OKD, PASSED),
        (CheckLayer::Seven, false) => (L7STS, FAILED),
        (CheckLayer::Program, true) => (PROCOK, PASSED),
        (CheckLayer::Program, false) if why == external::TIMED_OUT => (PROCTOUT, FAILED),
        (CheckLayer::Program, false) => (PROCERR, FAILED),
    }
}

/// Whether it takes no new clients, by the operator's word or by its own.
fn is_leaving(server: &Server) -> bool {
    server.is_stopping() || server.admin_state() == AdminState::Drain
}

/// Says that a server changed its state: a note for the operator, and a mail when its route has
/// alerts. HAProxy's levels: a server that goes down is an alert, unless it was leaving; a server
/// that comes up is a notice.
fn announce(server: &Server, alert: Option<&Alert>, up: bool, was_leaving: bool, why: &str) {
    if up {
        note!("Server {} is UP", server.name());
    } else {
        note!("Server {} is DOWN, reason: {why}", server.name());
    }
    let Some(alert) = alert else { return };
    let level = if up || was_leaving { SyslogLevel::Notice } else { SyslogLevel::Alert };
    let live: Vec<bool> = server.pool().map(|pool| pool.servers().iter().filter(|s| s.usable()).map(|s| s.backup).collect()).unwrap_or_default();
    let active = live.iter().filter(|backup| !**backup).count();
    let backup = live.len() - active;
    let state = if up { "UP" } else { "DOWN" };
    let text = format!("Server {}/{} is {state}, reason: {why}. {active} active and {backup} backup servers left.", alert.label, server.name());
    alert.report(level, &text);
}

/// Mails a check's line (`option log-health-checks`, at the level `info`) with the route's name.
fn report_check(alert: Option<&Alert>, server: &Server, line: impl Fn(&str) -> String) {
    if let Some(alert) = alert {
        alert.report(SyslogLevel::Info, &line(&format!("{}/{}", alert.label, server.name())));
    }
}

/// Adds a rule's `comment` to a failure reason, as HAProxy's tcpcheck.c does.
pub(super) fn with_comment(reason: String, comment: Option<&str>) -> String {
    match comment {
        Some(c) => format!("{reason} comment: {c}"),
        None => reason,
    }
}

/// Result of a check that passed the connect and the probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Pass,
    /// It passes, but the server gets no new clients: a 404 with `disable-on-404`, or a rule that says so.
    Drain,
}
