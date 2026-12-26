//! Turns a `HealthCheck` into what a check runs: compiled HTTP rules, tcp-check steps and the
//! probe, and the `CheckParams` that carry them.

use std::sync::Arc;

use regex::bytes::Regex;
use uniproxy_acl::cond::AclSet;
use uniproxy_config::model::{CheckKind, ExpectOpts, HealthCheck, HttpBody, HttpRule, TcpExpect, TcpStep};

use super::fmt::Fmt;
use super::protocols::Protocol;
use super::vars::Action;
use super::*;

pub(super) fn compile_rule(r: &HttpRule) -> Rule {
    let test = match &r.test {
        HttpTest::Status(v) => Test::Status(v.clone()),
        HttpTest::RStatus(p) => Test::RStatus(compile(p)),
        HttpTest::String(b) => Test::Bytes(b.clone()),
        HttpTest::RString(p) => Test::RString(compile(p)),
        HttpTest::Header { name, value, whole } => Test::Header {
            name: compile_like(name, true),
            value: value.as_ref().map(|v| compile_like(v, false)),
            whole: *whole,
        },
    };
    Rule { negate: r.negate, test, comment: r.comment.clone(), opts: r.opts.clone() }
}

pub(super) fn compile(pattern: &str) -> Option<Regex> {
    Regex::new(pattern).ok()
}

/// Names of headers are compared in lower case, so the text of one is put in it (`name`).
fn compile_like(p: &Pattern, name: bool) -> Like {
    match p.how {
        PatternHow::Regex if name => Like::Regex(compile(&format!("(?i){}", p.text))),
        PatternHow::Regex => Like::Regex(compile(&p.text)),
        how if name => Like::Text(how, p.text.to_ascii_lowercase()),
        how => Like::Text(how, p.text.clone()),
    }
}

fn compile_want(want: &TcpExpect, acls: &AclSet) -> Result<Want, String> {
    Ok(match want {
        TcpExpect::String(b) | TcpExpect::Binary(b) => Want::Bytes(b.clone()),
        TcpExpect::RString(p) => Want::Regex(compile(p)),
        TcpExpect::RBinary(p) => Want::HexRegex(compile(p)),
        TcpExpect::StringLf(f) => Want::Fmt { fmt: Fmt::compile(f, acls)?, hex: false },
        TcpExpect::BinaryLf(f) => Want::Fmt { fmt: Fmt::compile(f, acls)?, hex: true },
        TcpExpect::Not(want) => Want::Not(Box::new(compile_want(want, acls)?)),
    })
}

pub(super) fn compile_steps(steps: &[TcpStep], acls: &AclSet) -> Result<Arc<[Step]>, String> {
    steps
        .iter()
        .map(|s| {
            Ok(match s {
                TcpStep::Send(b) => Step::Send(b.clone()),
                TcpStep::SendFmt(f) => Step::SendFmt(Fmt::compile(f, acls)?),
                TcpStep::SendBinaryFmt(f) => Step::SendBinaryFmt(Fmt::compile(f, acls)?),
                TcpStep::Expect(want, comment, opts) => Step::Expect(compile_want(want, acls)?, comment.clone(), opts.clone()),
                TcpStep::Var(a) => Step::Var(Action::compile(a, acls)?),
                TcpStep::Comment(text) => Step::Comment(text.clone()),
            })
        })
        .collect::<Result<Vec<_>, String>>()
        .map(Into::into)
}

/// tcp-check of `option redis-check`: `PING`, expect `+PONG` (tcpcheck.c).
pub(super) fn redis_steps() -> Vec<TcpStep> {
    vec![
        TcpStep::Send(b"*1\r\n$4\r\nPING\r\n".to_vec()),
        TcpStep::Expect(TcpExpect::String(b"+PONG\r\n".to_vec()), None, ExpectOpts::default()),
    ]
}

/// tcp-check of `option smtpchk`: the 3-digit banner, `HELO localhost`, then a 2xx reply (tcpcheck.c).
pub(super) fn smtp_steps() -> Vec<TcpStep> {
    vec![
        TcpStep::Expect(TcpExpect::RString("^[0-9]{3}[ \r]".into()), None, ExpectOpts::default()),
        TcpStep::Send(b"HELO localhost\r\n".to_vec()),
        TcpStep::Expect(TcpExpect::RString("^2[0-9]{2}[ \r]".into()), None, ExpectOpts::default()),
    ]
}

/// The names of `h2,http/1.1`.
pub(super) fn protocols_of(alpn: Option<&str>) -> Arc<[Vec<u8>]> {
    alpn.iter().flat_map(|list| list.split(',')).map(|name| name.as_bytes().to_vec()).collect()
}

impl CheckParams {
    /// The check of a `HealthCheck`, with its formats and expressions compiled. An error is the
    /// text of the first one that does not compile.
    pub fn compile(h: &HealthCheck, acls: &AclSet) -> Result<CheckParams, String> {
        let probe = match &h.kind {
            CheckKind::Http => {
                let mut http = HttpProbe::new(h.path.as_deref().unwrap_or("/"), &h.expect, h.disable_on_404);
                http.method = h.method.clone();
                http.host = h.host.as_deref().map(|f| Fmt::compile(f, acls)).transpose()?;
                http.send_state = h.send_state;
                http.h2 = h.h2;
                http.http10 = h.version.as_deref() == Some("HTTP/1.0");
                http.no_host = h.host.as_deref() == Some("");
                http.fcgi = h.fcgi.clone();
                http.send_comment = h.send_comment.clone();
                http.path_fmt = h.path_fmt.as_deref().map(|f| Fmt::compile(f, acls)).transpose()?;
                http.body = match &h.body {
                    None => None,
                    Some(HttpBody::Text(t)) => Some(Body::Text(t.clone().into_bytes())),
                    Some(HttpBody::Fmt(f)) => Some(Body::Fmt(Fmt::compile(f, acls)?)),
                };
                http.headers = h.headers.iter().map(|(n, v)| Ok((n.clone(), Fmt::compile(v, acls)?))).collect::<Result<_, String>>()?;
                http.pre = h.vars.iter().map(|a| Action::compile(a, acls)).collect::<Result<Vec<_>, _>>()?;
                Probe::Http(Arc::new(http))
            }
            CheckKind::Redis => Probe::Sequence(compile_steps(&redis_steps(), acls)?),
            CheckKind::Smtp => Probe::Sequence(compile_steps(&smtp_steps(), acls)?),
            CheckKind::Tcp if h.tcp_steps.is_empty() => Probe::Connect,
            CheckKind::Tcp => Probe::Sequence(compile_steps(&h.tcp_steps, acls)?),
            CheckKind::Grpc { service } => {
                if service.len() >= 128 {
                    return Err("grpc service longer than 127 bytes".into());
                }
                Probe::Grpc(Arc::new(GrpcProbe { service: service.clone() }))
            }
            CheckKind::Mysql { user, mode } => Probe::Protocol(Arc::new(Protocol::Mysql { user: user.clone(), mode: *mode })),
            CheckKind::Pgsql { user } => Probe::Protocol(Arc::new(Protocol::Pgsql { user: user.clone() })),
            CheckKind::Ldap => Probe::Protocol(Arc::new(Protocol::Ldap)),
            CheckKind::SslHello => Probe::Protocol(Arc::new(Protocol::SslHello)),
            CheckKind::Spop => Probe::Protocol(Arc::new(Protocol::Spop)),
            CheckKind::External { command, path } => {
                Probe::External(Arc::new(ExternalProbe { command: command.clone(), path: path.clone() }))
            }
            kind @ (CheckKind::Udp { .. } | CheckKind::Dns { .. }) => match UdpProbe::of(kind) {
                Some(probe) => Probe::Udp(Arc::new(probe?)),
                None => Probe::Connect,
            },
        };
        Ok(CheckParams {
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
            socks4: h.socks4,
            own_tls: None,
            observe: h.observe,
            error_limit: h.error_limit,
            on_error: h.on_error,
            links: super::links::compile_links(h, acls)?,
            comment: h.comment.clone(),
            alpn: protocols_of(h.alpn.as_deref()),
            port_expr: h.port_expr.as_deref().map(|e| Sexpr::compile(e, acls)).transpose()?,
            reuse: h.reuse,
            backend: None,
        })
    }
}
