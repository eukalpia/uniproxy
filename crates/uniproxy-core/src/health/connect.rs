//! One connection of a check: its connect, then its probe (HAProxy `tcpcheck.c`). A check runs its
//! connections in order (see `links`) under one timeout, [`check_once`].

use std::cell::Cell;
use std::time::Duration;

use uniproxy_rt::{self as rt};

use super::http_probe::{http_exchange, http_verdict, run_steps};
use super::state::state_header;
use super::{CheckParams, HttpProbe, Outcome, Probe, READ_LIMIT, Vars, external, fcgi_exchange, h2_exchange, links, protocols, request, target, udp_probe, with_comment};
use crate::lb::Server;
use crate::upstream::{Upstream, connect_first};

/// Where a check is, for the reason of its timeout: the whole check has one timeout, so the reason
/// names what was waited for when it ran out.
#[derive(Default)]
pub(super) struct Progress<'a> {
    /// The connect of a connection is in progress.
    connecting: Cell<bool>,
    /// The probe of the connection in progress.
    probe: Cell<Option<&'a Probe>>,
    /// The comment of the tcp-check step in progress (`run_steps` sets it).
    pub step: Cell<Option<&'a str>>,
    /// The `comment` of the connection in progress (its link in `then`).
    pub link: Cell<Option<&'a str>>,
}

impl Progress<'_> {
    fn timeout_reason(&self, timeout: Duration) -> String {
        if self.connecting.get() {
            return "Layer4 timeout".into();
        }
        match self.probe.get() {
            Some(Probe::Sequence(_)) => with_comment("Layer7 timeout".into(), self.step.get()),
            Some(Probe::Http(_) | Probe::Grpc(_)) => format!("Layer7 timeout after {timeout:?}"),
            _ => "Layer7 timeout".into(),
        }
    }
}

/// Runs the whole check: every connection of it, under the check's one timeout. The `Err` text is
/// the reason (HAProxy's `Layer4`/`Layer7` wording).
pub(super) async fn check_once(server: &Server, p: &CheckParams, state: (bool, u32)) -> Result<Outcome, String> {
    if let Probe::External(probe) = &p.probe {
        // It may have to wait for its turn, and its time begins after that.
        return external::run(server, p, probe).await;
    }
    let progress = Progress::default();
    // One set of variables for the whole run: a connection sets what the next one reads.
    let mut vars = Vars::default();
    match rt::timeout(p.timeout, links::connections(server, p, state, &progress, &mut vars)).await {
        Ok(verdict) => verdict,
        Err(_) => Err(with_comment(progress.timeout_reason(p.timeout), progress.link.get())),
    }
}

/// One connection: the connect with its own parameters, then its probe. The connection is closed
/// when this returns; the variables of the run are kept.
pub(super) async fn connection<'a>(
    server: &Server,
    p: &'a CheckParams,
    state: (bool, u32),
    progress: &Progress<'a>,
    vars: &mut Vars,
) -> Result<Outcome, String> {
    if let Probe::Udp(probe) = &p.probe {
        return udp_probe::run(server, p, probe).await;
    }
    progress.connecting.set(true);
    let mut plan = target::plan(server, p)?;
    let conn = match connect_first(&plan.addrs, plan.tls.as_ref(), plan.announced.take(), p.timeout, &plan.way).await {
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
    progress.connecting.set(false);
    progress.probe.set(Some(&p.probe));
    progress.step.set(None);
    match &p.probe {
        Probe::Connect | Probe::Udp(_) | Probe::External(_) => Ok(Outcome::Pass),
        Probe::Sequence(steps) => run_steps(&conn, steps, server.name(), &progress.step, vars).await,
        Probe::Protocol(proto) => protocols::run(&conn, proto).await.map(|()| Outcome::Pass),
        Probe::Http(h) => {
            let state_header = h.send_state.then(|| state_header(server, p, state));
            let built = request::build(h, server, known_as(server, &plan), state_header, vars);
            ask_http(&conn, h, &built, plan.tls.is_some()).await
        }
        Probe::Grpc(g) => {
            let (fields, body) = request::grpc(&g.service, &known_as(server, &plan), scheme(plan.tls.is_some()))?;
            let req = h2_exchange::Request { fields, body: Some(&body) };
            let reply = h2_exchange::exchange(&conn, req, READ_LIMIT).await?;
            request::grpc_verdict(&reply).map(|()| Outcome::Pass)
        }
    }
}

/// What a server is called by a check that does not say it: the name in its TLS (servers with
/// virtual hosts look at both), else its [host and port](Server::authority).
fn known_as(server: &Server, plan: &target::Plan) -> String {
    match plan.tls.as_ref().map(|t| &t.name) {
        Some(uniproxy_tls::ServerName::DnsName(n)) => n.as_ref().to_string(),
        _ => server.authority(),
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

/// The verdict on an HTTP reply: the expect rules, and a 404 that drains with `disable-on-404`.
fn judge_http(h: &HttpProbe, status: u16, headers: &[(String, String)], body: &[u8]) -> Result<Outcome, String> {
    if status == 404 && h.disable_on_404 {
        return Ok(Outcome::Drain);
    }
    http_verdict(h, status, headers, body)
        .map_err(|comment| with_comment(format!("Layer7 wrong status or expectation (status {status})"), comment))
}
