//! Turns a `HealthCheck` into what a check runs: compiled HTTP rules, tcp-check steps and the
//! probe, and the `CheckParams` that carry them.

use std::sync::Arc;

use regex::bytes::Regex;
use uniproxy_config::model::{CheckKind, HealthCheck, HttpRule, TcpExpect, TcpStep};

use super::protocols::Protocol;
use super::*;

pub(super) fn compile_rule(r: &HttpRule) -> Rule {
    let test = match &r.test {
        HttpTest::Status(v) => Test::Status(v.clone()),
        HttpTest::RStatus(p) => Test::RStatus(compile(p)),
        HttpTest::String(b) => Test::Bytes(b.clone()),
        HttpTest::RString(p) => Test::RString(compile(p)),
        HttpTest::Header { name, value } => Test::Header { name: name.to_ascii_lowercase(), value: value.clone() },
    };
    Rule { negate: r.negate, test, comment: r.comment.clone() }
}

pub(super) fn compile(pattern: &str) -> Option<Regex> {
    Regex::new(pattern).ok()
}

pub(super) fn compile_steps(steps: &[TcpStep]) -> Arc<[Step]> {
    steps
        .iter()
        .map(|s| match s {
            TcpStep::Send(b) => Step::Send(b.clone()),
            TcpStep::Expect(TcpExpect::String(b) | TcpExpect::Binary(b), comment) => {
                Step::Expect(Want::Bytes(b.clone()), comment.clone())
            }
            TcpStep::Expect(TcpExpect::RString(p), comment) => Step::Expect(Want::Regex(compile(p)), comment.clone()),
        })
        .collect()
}

/// tcp-check of `option redis-check`: `PING`, expect `+PONG` (tcpcheck.c).
pub(super) fn redis_steps() -> Vec<TcpStep> {
    vec![
        TcpStep::Send(b"*1\r\n$4\r\nPING\r\n".to_vec()),
        TcpStep::Expect(TcpExpect::String(b"+PONG\r\n".to_vec()), None),
    ]
}

/// tcp-check of `option smtpchk`: the 3-digit banner, `HELO localhost`, then a 2xx reply (tcpcheck.c).
pub(super) fn smtp_steps() -> Vec<TcpStep> {
    vec![
        TcpStep::Expect(TcpExpect::RString("^[0-9]{3}[ \r]".into()), None),
        TcpStep::Send(b"HELO localhost\r\n".to_vec()),
        TcpStep::Expect(TcpExpect::RString("^2[0-9]{2}[ \r]".into()), None),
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
            port: h.port,
            addr: h.addr,
            tls: h.tls,
            send_proxy: h.send_proxy,
            own_tls: None,
            observe: h.observe,
            error_limit: h.error_limit,
            on_error: h.on_error,
        }
    }
}
