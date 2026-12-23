//! The `health` block of a route and of a TCP listener. Only fields that differ from the
//! defaults are written.
use super::quote;
use crate::time::format_ms;
use std::fmt::Write;
use std::time::Duration;
use uniproxy_config::model::{
    AgentCheck, CheckKind, HealthCheck, HttpRule, HttpTest, InitState, MysqlMode, ObserveMode, OnError, ServerCheck, TcpExpect, TcpStep,
};

fn ms(d: Duration) -> String {
    quote(&format_ms(d.as_millis() as u64))
}

pub(super) fn health(h: &HealthCheck, tcp: bool) -> String {
    if !h.enabled {
        return "off".into();
    }
    let mut out = String::from("{");
    match &h.kind {
        CheckKind::Http => {
            let _ = write!(out, "path: {}, ", quote(h.path.as_deref().unwrap_or("/")));
            if h.method != "GET" {
                let _ = write!(out, "method: {}, ", h.method);
            }
        }
        CheckKind::Tcp if !tcp => out.push_str("type: tcp, "),
        CheckKind::Mysql { user, mode } => {
            out.push_str("type: mysql, ");
            if let Some(user) = user {
                let _ = write!(out, "user: {}, ", quote(user));
                if *mode == MysqlMode::Pre41 {
                    out.push_str("mysql: pre41, ");
                }
            }
        }
        CheckKind::Pgsql { user } => {
            let _ = write!(out, "type: pgsql, user: {}, ", quote(user));
        }
        CheckKind::Ldap => out.push_str("type: ldap, "),
        CheckKind::SslHello => out.push_str("type: ssl_hello, "),
        CheckKind::Redis => out.push_str("type: redis, "),
        CheckKind::Smtp => out.push_str("type: smtp, "),
        // The default of a TCP listener; the importer makes no others.
        CheckKind::Tcp => {}
    }
    let _ = write!(out, "every: {}, timeout: {}, rise: {}, fall: {}", ms(h.every), ms(h.timeout), h.rise, h.fall);
    extras(&mut out, h);
    out.push('}');
    out
}

fn extras(out: &mut String, h: &HealthCheck) {
    if let Some(d) = h.fastinter {
        let _ = write!(out, ", fastinter: {}", ms(d));
    }
    if let Some(d) = h.downinter {
        let _ = write!(out, ", downinter: {}", ms(d));
    }
    if h.init_state != InitState::FullyUp {
        let _ = write!(out, ", init_state: {}", init_state(h.init_state));
    }
    if h.log_checks {
        out.push_str(", log_checks: true");
    }
    if h.disable_on_404 {
        out.push_str(", disable_on_404: true");
    }
    let target = ServerCheck { port: h.port, addr: h.addr, tls: h.tls, send_proxy: h.send_proxy, sni: h.sni.clone(), ..ServerCheck::default() };
    for part in check_parts(&target) {
        let _ = write!(out, ", {part}");
    }
    if let Some(host) = &h.host {
        let _ = write!(out, ", host: {}", quote(host));
    }
    if !h.headers.is_empty() {
        let items: Vec<String> = h.headers.iter().map(|(k, v)| format!("{}: {}", quote(k), quote(v))).collect();
        let _ = write!(out, ", headers: {{{}}}", items.join(", "));
    }
    if !h.expect.is_empty() {
        let items: Vec<String> = h.expect.iter().map(rule).collect();
        let _ = write!(out, ", expect: [{}]", items.join(", "));
    }
    if !h.tcp_steps.is_empty() {
        let items: Vec<String> = h.tcp_steps.iter().map(step).collect();
        let _ = write!(out, ", tcp: [{}]", items.join(", "));
    }
    if let Some(a) = &h.agent {
        let _ = write!(out, ", agent: {}", agent(a));
    }
    if let Some(o) = h.observe {
        let _ = write!(out, ", observe: {}", observe(o));
    }
    if h.error_limit != 10 {
        let _ = write!(out, ", error_limit: {}", h.error_limit);
    }
    if h.on_error != OnError::FailCheck {
        let _ = write!(out, ", on_error: {}", on_error(h.on_error));
    }
}

/// `to[].check`.
pub(super) fn server_check(c: &ServerCheck) -> String {
    if c.off { "off".into() } else { format!("{{{}}}", check_parts(c).join(", ")) }
}

/// The keys that a route and a server both have.
fn check_parts(c: &ServerCheck) -> Vec<String> {
    let parts = [
        c.port.map(|v| format!("port: {v}")),
        c.addr.map(|v| format!("addr: {}", quote(&v.to_string()))),
        c.tls.map(|v| format!("tls: {v}")),
        c.send_proxy.map(|v| format!("send_proxy: {v}")),
        c.sni.as_ref().map(|v| format!("sni: {}", quote(v))),
        c.every.map(|v| format!("every: {}", ms(v))),
        c.timeout.map(|v| format!("timeout: {}", ms(v))),
        c.fastinter.map(|v| format!("fastinter: {}", ms(v))),
        c.downinter.map(|v| format!("downinter: {}", ms(v))),
        c.rise.map(|v| format!("rise: {v}")),
        c.fall.map(|v| format!("fall: {v}")),
    ];
    parts.into_iter().flatten().collect()
}

fn init_state(s: InitState) -> &'static str {
    match s {
        InitState::Up => "up",
        InitState::Down => "down",
        InitState::FullyUp => "fully-up",
        InitState::FullyDown => "fully-down",
    }
}

fn observe(o: ObserveMode) -> &'static str {
    match o {
        ObserveMode::Layer4 => "layer4",
        ObserveMode::Layer7 => "layer7",
    }
}

fn on_error(o: OnError) -> &'static str {
    match o {
        OnError::FastInter => "fastinter",
        OnError::FailCheck => "fail-check",
        OnError::SuddenDeath => "sudden-death",
        OnError::MarkDown => "mark-down",
    }
}

fn agent(a: &AgentCheck) -> String {
    let mut s = format!("{{port: {}, inter: {}", a.port, ms(a.inter));
    if let Some(send) = &a.send {
        let _ = write!(s, ", send: {}", quote(&escape(send)));
    }
    s.push('}');
    s
}

fn rule(r: &HttpRule) -> String {
    let (key, value) = match &r.test {
        HttpTest::Status(list) => ("status", quote(&ranges(list))),
        HttpTest::RStatus(re) => ("rstatus", quote(re)),
        HttpTest::String(b) => ("string", quote(&String::from_utf8_lossy(b))),
        HttpTest::RString(re) => ("rstring", quote(re)),
        HttpTest::Header { name, value: None } => ("header", format!("{{name: {}}}", quote(name))),
        HttpTest::Header { name, value: Some(v) } => ("header", format!("{{name: {}, value: {}}}", quote(name), quote(v))),
    };
    let key = if r.negate { quote(&format!("!{key}")) } else { key.to_string() };
    with_comment(&key, &value, r.comment.as_deref())
}

fn with_comment(key: &str, value: &str, comment: Option<&str>) -> String {
    match comment {
        Some(c) => format!("{{{key}: {value}, comment: {}}}", quote(c)),
        None => format!("{{{key}: {value}}}"),
    }
}

fn ranges(list: &[(u16, u16)]) -> String {
    list.iter()
        .map(|(lo, hi)| if lo == hi { lo.to_string() } else { format!("{lo}-{hi}") })
        .collect::<Vec<_>>()
        .join(", ")
}

fn step(s: &TcpStep) -> String {
    match s {
        TcpStep::Send(bytes) => format!("{{send: {}}}", quote(&escape(bytes))),
        TcpStep::Expect(want, comment) => {
            let (key, value) = match want {
                TcpExpect::RString(re) => ("rstring", quote(re)),
                // The text of `string` is taken as it is written.
                TcpExpect::String(b) if b.iter().all(|c| matches!(c, 0x20..=0x7e)) => ("string", quote(&String::from_utf8_lossy(b))),
                TcpExpect::String(b) | TcpExpect::Binary(b) => {
                    ("binary", quote(&b.iter().map(|x| format!("{x:02x}")).collect::<String>()))
                }
            };
            format!("{{expect: {}}}", with_comment(key, &value, comment.as_deref()))
        }
    }
}

pub(super) fn escape(bytes: &[u8]) -> String {
    let mut out = String::new();
    for &b in bytes {
        match b {
            b'\\' => out.push_str("\\\\"),
            b'\r' => out.push_str("\\r"),
            b'\n' => out.push_str("\\n"),
            b'\t' => out.push_str("\\t"),
            0x20..=0x7e => out.push(char::from(b)),
            _ => {
                let _ = write!(out, "\\x{b:02x}");
            }
        }
    }
    out
}
