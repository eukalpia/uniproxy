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

use std::sync::Arc;
use std::time::Duration;

use regex::bytes::Regex;
use uniproxy_config::model::{
    AgentCheck, HttpRule, HttpTest, InitState, ObserveMode, OnError,
};
use uniproxy_rt::{self as rt};

use crate::lb::{AdminState, Pool, Server};
use crate::upstream::ServerTls;

pub mod protocols;
mod agent_check;
mod compile;
use compile::compile_rule;
mod http_probe;
mod per_server;
mod target;
pub use per_server::{Checks, ChecksBuilder};
pub use http_probe::http_expect_ok;
use agent_check::agent_loop;
use http_probe::{contains, http_exchange, http_expect_failure, run_steps};
use protocols::Protocol;
use uniproxy_rt::note;

/// Most bytes one check reads from a backend for an expect (HAProxy-like bound, 16 KiB).
pub const READ_LIMIT: usize = 16 * 1024;
/// Most bytes of response headers a HTTP check accepts before giving up.
const HEAD_LIMIT: usize = 16 * 1024;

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
}

/// One tcp-check step, compiled for matching.
#[derive(Debug, Clone)]
pub enum Step {
    Send(Vec<u8>),
    /// With the comment for the reason, when nothing of the kind comes.
    Expect(Want, Option<String>),
}

/// What an `expect` step waits for in the reply to the last `send`.
#[derive(Debug, Clone)]
pub enum Want {
    /// Substring of the reply. An empty needle matches at once.
    Bytes(Vec<u8>),
    /// Regular expression over the reply. `None`: the pattern did not compile, never matches.
    Regex(Option<Regex>),
}

impl Want {
    /// Whether `window` (the reply so far) satisfies this expect.
    pub fn matches(&self, window: &[u8]) -> bool {
        match self {
            Want::Bytes(needle) => contains(window, needle),
            Want::Regex(re) => re.as_ref().is_some_and(|re| re.is_match(window)),
        }
    }
}

/// HTTP check: the request and the compiled `expect` rules.
#[derive(Debug, Clone)]
pub struct HttpProbe {
    pub method: String,
    pub path: String,
    /// `Host:` value; `None` — the TLS name when there is one, else the server address.
    pub host: Option<String>,
    /// Extra request headers (`health.headers`).
    pub headers: Vec<(String, String)>,
    rules: Vec<Rule>,
    /// HAProxy `disable-on-404`: a 404 drains the server instead of failing the check.
    pub disable_on_404: bool,
}

#[derive(Debug, Clone)]
struct Rule {
    negate: bool,
    test: Test,
    comment: Option<String>,
}

#[derive(Debug, Clone)]
enum Test {
    Status(Vec<(u16, u16)>),
    RStatus(Option<Regex>),
    Bytes(Vec<u8>),
    RString(Option<Regex>),
    Header { name: String, value: Option<String> },
}

impl HttpProbe {
    pub fn new(path: &str, rules: &[HttpRule], disable_on_404: bool) -> HttpProbe {
        HttpProbe {
            method: "GET".into(),
            path: path.to_string(),
            host: None,
            headers: Vec::new(),
            rules: rules.iter().map(compile_rule).collect(),
            disable_on_404,
        }
    }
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
    let n = pool.servers().len().max(1) as u32;
    for (i, server) in pool.servers().iter().enumerate() {
        // The state of a server that tracks another one comes from there: no check, no agent.
        let Some(params) = checks.of(i).filter(|_| !server.is_tracking()) else { continue };
        let (init_up, _) = initial_state(params.init_state, params.rise, params.fall);
        server.begin(init_up);
        server.passive().configure(params.observe, params.error_limit, params.on_error);
        let (server, params) = (server.clone(), params.clone());
        let delay = params.every * i as u32 / n;
        if let Some(agent) = params.agent.clone() {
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
}

async fn check_loop(server: Arc<Server>, p: CheckParams) {
    let (mut up, mut health) = initial_state(p.init_state, p.rise, p.fall);
    let mut last_failure: Option<String> = None;
    // Set when a 404 drained the server, so only that drain is undone (not an operator's).
    let mut drained_by_check = false;
    loop {
        let started = rt::now();
        if !server.checks_enabled() || !server.is_placed() {
            // Disabled checks (runtime API), maintenance, or no address yet: keep the last state.
            rt::sleep_until(started + p.every).await;
            continue;
        }
        // Passive errors from live traffic, queued by the proxy (HAProxy on-error): the action
        // is this round's result. The active check is skipped, so a healthy probe cannot undo
        // it at once; the next check comes after fastinter (HAProxy forces fastinter).
        if let Some(action) = server.passive().take_pending() {
            match action {
                OnError::FastInter => {}
                OnError::FailCheck => {
                    apply_result(&server, &p, &mut up, &mut health, false, "passive error");
                }
                OnError::SuddenDeath => {
                    // One more failed check marks the server down.
                    if up {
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
            sleep_until_or_passive(&server, started + p.fastinter.unwrap_or(p.every)).await;
            continue;
        }
        // Boxed: the connect/TLS state is large (about 5 KiB) and lives only during a check;
        // inline it would stay in every sleeping task (one per server, 500 sites = 2.5 MB).
        let result = Box::pin(check_once(&server, &p)).await;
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
        sleep_until_or_passive(&server, started + next_interval(&p, up, health)).await;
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

/// Result of a check that passed the connect and the probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Pass,
    /// HTTP 404 with `disable-on-404`: passes, but the server is drained.
    Drain,
}

/// Connect, then the probe. The `Err` text is the reason (HAProxy's `Layer4`/`Layer7` wording).
async fn check_once(server: &Server, p: &CheckParams) -> Result<Outcome, String> {
    let timeout = p.timeout;
    let plan = target::plan(server, p)?;
    let conn = match crate::upstream::connect_first(&plan.addrs, plan.tls.as_ref(), plan.announced, timeout, &Default::default())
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
        Probe::Sequence(steps) => match rt::timeout(timeout, run_steps(&conn, steps)).await {
            Ok(Ok(())) => Ok(Outcome::Pass),
            Ok(Err(e)) => Err(e),
            Err(_) => Err("Layer7 timeout".into()),
        },
        Probe::Protocol(proto) => match rt::timeout(timeout, protocols::run(&conn, proto)).await {
            Ok(Ok(())) => Ok(Outcome::Pass),
            Ok(Err(e)) => Err(e),
            Err(_) => Err("Layer7 timeout".into()),
        },
        Probe::Http(h) => {
            // Host: `health.host`, else the name of this check's TLS (virtual-hosted TLS
            // backends), else the address.
            let host = match (&h.host, plan.tls.as_ref().map(|t| &t.name)) {
                (Some(host), _) => host.clone(),
                (None, Some(uniproxy_tls::ServerName::DnsName(n))) => n.as_ref().to_string(),
                (None, _) => server.name().to_string(),
            };
            let mut req = format!("{} {} HTTP/1.1\r\nhost: {host}\r\nuser-agent: uniproxy-check\r\n", h.method, h.path);
            for (name, value) in &h.headers {
                // Header values are one line: a newline in the config must not split the request.
                let value: String = value.chars().map(|c| if c == '\r' || c == '\n' { ' ' } else { c }).collect();
                req.push_str(&format!("{name}: {value}\r\n"));
            }
            req.push_str("connection: close\r\n\r\n");
            match rt::timeout(timeout, http_exchange(&conn, req.into_bytes(), h)).await {
                Ok(Ok((status, headers, body))) => {
                    if status == 404 && h.disable_on_404 {
                        return Ok(Outcome::Drain);
                    }
                    match http_expect_failure(h, status, &headers, &body) {
                        Ok(()) => Ok(Outcome::Pass),
                        Err(comment) => Err(with_comment(format!("Layer7 wrong status or expectation (status {status})"), comment)),
                    }
                }
                Ok(Err(e)) => Err(e),
                Err(_) => Err(format!("Layer7 timeout after {timeout:?}")),
            }
        }
    }
}
