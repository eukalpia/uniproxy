//! Active health checks (HAProxy `check.c`, `tcpcheck.c`; subset, see docs/parity-status.yaml).
//!
//! One task per server, all on the thread that calls [`run_tcp_checks`]. A check is a TCP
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

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use regex::bytes::Regex;
use uniproxy_buf::Buf;
use uniproxy_config::model::{
    AgentCheck, CheckKind, HealthCheck, HttpRule, HttpTest, InitState, ObserveMode, OnError, TcpExpect, TcpStep,
};
use uniproxy_rt::{self as rt, AsyncStream, TcpStream};

use crate::agent::{self, AgentReply, REPLY_LIMIT};
use crate::lb::{AdminState, Pool, Server};

pub mod protocols;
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
    /// Passive observation (HAProxy `observe`), error threshold and action.
    pub observe: Option<ObserveMode>,
    pub error_limit: u32,
    pub on_error: OnError,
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
    Expect(Want),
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

fn compile_rule(r: &HttpRule) -> Rule {
    let test = match &r.test {
        HttpTest::Status(v) => Test::Status(v.clone()),
        HttpTest::RStatus(p) => Test::RStatus(compile(p)),
        HttpTest::String(b) => Test::Bytes(b.clone()),
        HttpTest::RString(p) => Test::RString(compile(p)),
        HttpTest::Header { name, value } => Test::Header { name: name.to_ascii_lowercase(), value: value.clone() },
    };
    Rule { negate: r.negate, test }
}

fn compile(pattern: &str) -> Option<Regex> {
    Regex::new(pattern).ok()
}

fn compile_steps(steps: &[TcpStep]) -> Arc<[Step]> {
    steps
        .iter()
        .map(|s| match s {
            TcpStep::Send(b) => Step::Send(b.clone()),
            TcpStep::Expect(TcpExpect::String(b)) | TcpStep::Expect(TcpExpect::Binary(b)) => {
                Step::Expect(Want::Bytes(b.clone()))
            }
            TcpStep::Expect(TcpExpect::RString(p)) => Step::Expect(Want::Regex(compile(p))),
        })
        .collect()
}

/// tcp-check of `option redis-check`: `PING`, expect `+PONG` (tcpcheck.c).
fn redis_steps() -> Vec<TcpStep> {
    vec![
        TcpStep::Send(b"*1\r\n$4\r\nPING\r\n".to_vec()),
        TcpStep::Expect(TcpExpect::String(b"+PONG\r\n".to_vec())),
    ]
}

/// tcp-check of `option smtpchk`: the 3-digit banner, `HELO localhost`, then a 2xx reply (tcpcheck.c).
fn smtp_steps() -> Vec<TcpStep> {
    vec![
        TcpStep::Expect(TcpExpect::RString("^[0-9]{3}[ \r]".into())),
        TcpStep::Send(b"HELO localhost\r\n".to_vec()),
        TcpStep::Expect(TcpExpect::RString("^2[0-9]{2}[ \r]".into())),
    ]
}

impl From<&HealthCheck> for CheckParams {
    fn from(h: &HealthCheck) -> Self {
        let probe = match &h.kind {
            CheckKind::Http => {
                let mut http = HttpProbe::new(h.path.as_deref().unwrap_or("/"), &h.expect, h.disable_on_404);
                http.method = h.method.clone();
                http.host = h.host.clone();
                http.headers = h.headers.clone();
                Probe::Http(Arc::new(http))
            }
            CheckKind::Redis => Probe::Sequence(compile_steps(&redis_steps())),
            CheckKind::Smtp => Probe::Sequence(compile_steps(&smtp_steps())),
            CheckKind::Tcp if h.tcp_steps.is_empty() => Probe::Connect,
            CheckKind::Tcp => Probe::Sequence(compile_steps(&h.tcp_steps)),
            CheckKind::Mysql { user, mode } => Probe::Protocol(Arc::new(Protocol::Mysql { user: user.clone(), mode: *mode })),
            CheckKind::Pgsql { user } => Probe::Protocol(Arc::new(Protocol::Pgsql { user: user.clone() })),
            CheckKind::Ldap => Probe::Protocol(Arc::new(Protocol::Ldap)),
            CheckKind::SslHello => Probe::Protocol(Arc::new(Protocol::SslHello)),
        };
        CheckParams {
            every: h.every,
            timeout: h.timeout,
            rise: h.rise,
            fall: h.fall,
            fastinter: h.fastinter,
            downinter: h.downinter,
            init_state: h.init_state,
            log_checks: h.log_checks,
            probe,
            agent: h.agent.clone(),
            sni: h.sni.clone(),
            observe: h.observe,
            error_limit: h.error_limit,
            on_error: h.on_error,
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

/// Runs checks for every server of `pool` forever. Spawn it with `rt::spawn`.
pub async fn run_tcp_checks(pool: Arc<Pool>, params: CheckParams) {
    let n = pool.servers().len().max(1) as u32;
    let (init_up, _) = initial_state(params.init_state, params.rise, params.fall);
    for (i, server) in pool.servers().iter().enumerate() {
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
    // With TLS the handshake (and certificate check) is part of the check (HAProxy check-ssl).
    // `check_sni` replaces the SNI name for this connection only.
    let sni_tls;
    let tls = match (&p.sni, server.tls.as_ref()) {
        (Some(name), Some(t)) => {
            let n = uniproxy_tls::ServerName::try_from(name.clone()).map_err(|_| format!("bad check_sni {name}"))?;
            sni_tls = crate::upstream::ServerTls { config: t.config.clone(), name: n };
            Some(&sni_tls)
        }
        _ => server.tls.as_ref(),
    };
    let conn = match crate::upstream::connect_with(server, tls, timeout, &Default::default()).await {
        Ok(c) => c,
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
            // Host: `health.host`, else the TLS name when there is one (virtual-hosted TLS
            // backends), else the address.
            let host = match (&h.host, server.tls.as_ref().map(|t| &t.name)) {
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
                    if http_expect_ok(h, status, &headers, &body) {
                        Ok(Outcome::Pass)
                    } else {
                        Err(format!("Layer7 wrong status or expectation (status {status})"))
                    }
                }
                Ok(Err(e)) => Err(e),
                Err(_) => Err(format!("Layer7 timeout after {timeout:?}")),
            }
        }
    }
}

/// True when the HTTP reply passes: the expect rules (all must hold; `!` inverts), or with no
/// rules, a 2xx or 3xx status. Pure, so tests can call it with any input.
pub fn http_expect_ok(p: &HttpProbe, status: u16, headers: &[(String, String)], body: &[u8]) -> bool {
    if p.rules.is_empty() {
        return (200..400).contains(&status);
    }
    p.rules.iter().all(|r| test_matches(&r.test, status, headers, body) != r.negate)
}

fn test_matches(t: &Test, status: u16, headers: &[(String, String)], body: &[u8]) -> bool {
    match t {
        Test::Status(ranges) => ranges.iter().any(|(lo, hi)| (*lo..=*hi).contains(&status)),
        Test::RStatus(re) => re.as_ref().is_some_and(|re| re.is_match(status.to_string().as_bytes())),
        Test::Bytes(needle) => contains(body, needle),
        Test::RString(re) => re.as_ref().is_some_and(|re| re.is_match(body)),
        Test::Header { name, value } => headers
            .iter()
            .any(|(n, v)| n == name && value.as_ref().is_none_or(|want| want == v)),
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    needle.is_empty() || hay.windows(needle.len()).any(|w| w == needle)
}

/// Reads at most `cap` bytes in total into `acc`. Returns the bytes this read brought (0 at EOF).
async fn recv_into<S: AsyncStream>(conn: &S, acc: &mut Vec<u8>, cap: usize) -> Result<usize, String> {
    let (r, buf) = conn.recv(rt::buf_pool().get()).await;
    match r {
        Ok(0) => Ok(0),
        Ok(n) => {
            let data = buf.as_slice();
            let take = n.min(data.len()).min(cap.saturating_sub(acc.len()));
            acc.extend_from_slice(&data[..take]);
            Ok(n)
        }
        Err(e) => Err(format!("Layer4 read error: {e}")),
    }
}

/// Runs tcp-check steps. The reply window restarts at each `send`; `expect` reads until its
/// rule holds or the window reaches [`READ_LIMIT`].
async fn run_steps<S: AsyncStream>(conn: &S, steps: &[Step]) -> Result<(), String> {
    let mut window: Vec<u8> = Vec::new();
    for step in steps {
        match step {
            Step::Send(bytes) => {
                window.clear();
                let (r, _) = conn.send_all(Buf::from_vec(bytes.clone())).await;
                r.map_err(|e| format!("Layer4 write error: {e}"))?;
            }
            Step::Expect(want) => {
                while !want.matches(&window) {
                    if window.len() >= READ_LIMIT {
                        return Err("Layer7 unexpected reply: no match within 16 KiB".into());
                    }
                    if recv_into(conn, &mut window, READ_LIMIT).await? == 0 {
                        return Err("Layer4 closed before the expected reply".into());
                    }
                }
            }
        }
    }
    Ok(())
}

/// Sends the request and reads the reply: the head always; the body only when an `expect`
/// rule looks at it (up to 16 KiB, or Content-Length when smaller).
async fn http_exchange<S: AsyncStream>(
    conn: &S,
    req: Vec<u8>,
    p: &HttpProbe,
) -> Result<(u16, Vec<(String, String)>, Vec<u8>), String> {
    let (r, _) = conn.send_all(Buf::from_vec(req)).await;
    r.map_err(|e| format!("Layer4 write error: {e}"))?;
    let need_body = p.rules.iter().any(|r| matches!(r.test, Test::Bytes(_) | Test::RString(_)));
    let cap = HEAD_LIMIT + READ_LIMIT;
    let mut acc: Vec<u8> = Vec::new();
    let head_end = loop {
        if let Some(pos) = find(&acc, b"\r\n\r\n") {
            break pos + 4;
        }
        if acc.len() >= HEAD_LIMIT {
            return Err("Layer7 invalid response: headers too large".into());
        }
        if recv_into(conn, &mut acc, cap).await? == 0 {
            return Err("Layer4 closed before the end of the headers".into());
        }
    };
    let (status, headers, content_len) = parse_head(&acc[..head_end - 4])?;
    if need_body {
        let want = content_len.unwrap_or(READ_LIMIT).min(READ_LIMIT);
        while acc.len() - head_end < want {
            if recv_into(conn, &mut acc, cap).await? == 0 {
                break;
            }
        }
    }
    let body_end = acc.len().min(head_end + READ_LIMIT);
    Ok((status, headers, acc[head_end.min(body_end)..body_end].to_vec()))
}

type Head = (u16, Vec<(String, String)>, Option<usize>);

/// Parses `HTTP/1.x NNN` and the header lines. Header names come back lowercase.
fn parse_head(head: &[u8]) -> Result<Head, String> {
    let text = String::from_utf8_lossy(head);
    let mut lines = text.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let rest = status_line
        .strip_prefix("HTTP/1.")
        .ok_or_else(|| "Layer7 invalid response: not an HTTP/1 reply".to_string())?;
    let code = rest.get(2..5).filter(|_| rest.as_bytes().get(1) == Some(&b' '));
    let status = code
        .and_then(|c| c.parse::<u16>().ok())
        .filter(|c| (100..=999).contains(c))
        .ok_or_else(|| "Layer7 invalid response: bad status line".to_string())?;
    let mut headers = Vec::new();
    let mut content_len = None;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let name = name.trim().to_ascii_lowercase();
            let value = value.trim().to_string();
            if name == "content-length" {
                content_len = value.parse::<usize>().ok();
            }
            headers.push((name, value));
        }
    }
    Ok((status, headers, content_len))
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Agent check loop: one connect, one line, every `inter`. Failures keep the last state.
async fn agent_loop(server: Arc<Server>, a: AgentCheck, timeout: Duration) {
    loop {
        let started = rt::now();
        if server.is_placed() {
            match agent_once(&server, &a, timeout).await {
                Ok(reply) => agent::apply(&server, &reply),
                Err(why) => note!("agent check for server {} failed: {why}", server.name()),
            }
        }
        rt::sleep_until(started + a.inter).await;
    }
}

async fn agent_once(server: &Server, a: &AgentCheck, timeout: Duration) -> Result<AgentReply, String> {
    let addr = SocketAddr::new(server.addr().ip(), a.port);
    let exchange = async {
        let stream = TcpStream::connect(addr).await.map_err(|e| format!("connect: {e}"))?;
        if let Some(send) = &a.send {
            let (r, _) = stream.send_all(Buf::from_vec(send.clone())).await;
            r.map_err(|e| format!("write: {e}"))?;
        }
        let mut acc = Vec::new();
        loop {
            if recv_into(&stream, &mut acc, REPLY_LIMIT).await? == 0 || acc.contains(&b'\n') || acc.len() >= REPLY_LIMIT {
                break;
            }
        }
        let end = acc.iter().position(|&b| b == b'\n').unwrap_or(acc.len());
        agent::parse_reply(&acc[..end]).map_err(|e| format!("bad reply: {e:?}"))
    };
    match rt::timeout(timeout, exchange).await {
        Ok(r) => r,
        Err(_) => Err(format!("no reply within {timeout:?}")),
    }
}
