//! The `health` block of a route and of a TCP listener. Only fields that differ from the
//! defaults are written.
use super::quote;
use crate::time::format_ms;
use std::collections::BTreeMap;
use std::fmt::Write;
use std::time::Duration;
use uniproxy_config::model::{
    AgentCheck, Backend, CheckKind, CheckLink, EXTERNAL_PATH, ExpectOpts, HealthCheck, HttpRule, HttpTest, InitState, LinkConnect, MysqlMode, ObserveMode, OnError, Pattern, ServerCheck, TcpExpect, TcpStep,
    HttpBody, VarAction, VarCond, VarValue,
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
            match &h.path_fmt {
                Some(f) => {
                    let _ = write!(out, "path_fmt: {}, ", quote(f));
                }
                None => {
                    let _ = write!(out, "path: {}, ", quote(h.path.as_deref().unwrap_or("/")));
                }
            }
            if h.method != "GET" {
                let _ = write!(out, "method: {}, ", quote(&h.method));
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
        CheckKind::Grpc { service } => {
            let _ = write!(out, "type: grpc, service: {}, ", quote(service));
        }
        CheckKind::SslHello => out.push_str("type: ssl_hello, "),
        CheckKind::Redis => out.push_str("type: redis, "),
        CheckKind::Smtp => out.push_str("type: smtp, "),
        CheckKind::Spop => out.push_str("type: spop, "),
        CheckKind::External { command, path } if path == EXTERNAL_PATH => {
            let _ = write!(out, "external: {}, ", quote(command));
        }
        CheckKind::External { command, path } => {
            let _ = write!(out, "external: {{command: {}, path: {}}}, ", quote(command), quote(path));
        }
        // The default of a TCP listener; the importer makes no others. (HAProxy has none over UDP.)
        CheckKind::Tcp | CheckKind::Udp { .. } | CheckKind::Dns { .. } => {}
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
    if h.send_state {
        out.push_str(", send_state: true");
    }
    if h.h2 {
        out.push_str(", h2: true");
    }
    if let Some(e) = &h.port_expr {
        let _ = write!(out, ", port_expr: {}", quote(e));
    }
    if let Some(c) = &h.comment {
        let _ = write!(out, ", comment: {}", quote(c));
    }
    let target = ServerCheck { port: h.port, addr: h.addr, tls: h.tls, send_proxy: h.send_proxy, socks4: h.socks4, sni: h.sni.clone(), alpn: h.alpn.clone(), reuse: h.reuse.then_some(true), ..ServerCheck::default() };
    for part in check_parts(&target) {
        let _ = write!(out, ", {part}");
    }
    request_keys(out, h);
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
    if !h.then.is_empty() {
        let items: Vec<String> = h.then.iter().map(link).collect();
        let _ = write!(out, ", then: [{}]", items.join(", "));
    }
}

/// The keys of the request of a check, and of its steps: host, body, vars, headers, expect, tcp.
fn request_keys(out: &mut String, h: &HealthCheck) {
    if let Some(host) = &h.host {
        let _ = write!(out, ", host: {}", quote(host));
    }
    if let Some(v) = &h.version {
        let _ = write!(out, ", version: {}", quote(v));
    }
    if let Some(c) = &h.send_comment {
        let _ = write!(out, ", send_comment: {}", quote(c));
    }
    match &h.body {
        Some(HttpBody::Text(t)) => {
            let _ = write!(out, ", body: {}", quote(t));
        }
        Some(HttpBody::Fmt(f)) => {
            let _ = write!(out, ", body_fmt: {}", quote(f));
        }
        None => {}
    }
    if !h.vars.is_empty() {
        let items: Vec<String> = h.vars.iter().map(var_step).collect();
        let _ = write!(out, ", vars: [{}]", items.join(", "));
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
        let items = steps(&h.tcp_steps);
        let _ = write!(out, ", tcp: [{}]", items.join(", "));
    }
}

/// One later connection of a check (`then`): its `connect`, then what it does there. The keys are
/// those the decoder reads for an item.
fn link(l: &CheckLink) -> String {
    let mut out = format!("{{connect: {{{}}}", connect(&l.connect));
    let p = &l.probe;
    match (&p.path_fmt, &p.path) {
        (Some(f), _) => {
            let _ = write!(out, ", path_fmt: {}", quote(f));
        }
        (None, Some(path)) => {
            let _ = write!(out, ", path: {}", quote(path));
        }
        (None, None) => {}
    }
    if p.kind == CheckKind::Http && p.method != "GET" {
        let _ = write!(out, ", method: {}", quote(&p.method));
    }
    if p.h2 {
        out.push_str(", h2: true");
    }
    request_keys(&mut out, p);
    out.push('}');
    out
}

/// The parameters of `connect`: `default: true` alone, or the options that are set.
fn connect(c: &LinkConnect) -> String {
    if c.default {
        return "default: true".into();
    }
    let parts = [
        c.port.map(|v| format!("port: {v}")),
        c.port_expr.as_ref().map(|v| format!("port_expr: {}", quote(v))),
        c.addr.map(|v| format!("addr: {}", quote(&v.to_string()))),
        c.tls.map(|v| format!("ssl: {v}")),
        c.sni.as_ref().map(|v| format!("sni: {}", quote(v))),
        c.alpn.as_ref().map(|v| format!("alpn: {}", quote(v))),
        c.send_proxy.map(|v| format!("send_proxy: {v}")),
        c.socks4.map(|v| format!("socks4: {v}")),
        c.comment.as_ref().map(|v| format!("comment: {}", quote(v))),
    ];
    parts.into_iter().flatten().collect::<Vec<_>>().join(", ")
}

/// `to[].check`: `off`, or a block; a block that refines a named check says so with `use`.
pub(super) fn server_check(c: &ServerCheck) -> String {
    if c.off {
        return "off".into();
    }
    let mut parts = check_parts(c);
    parts.extend(own_values(c));
    if let Some(name) = &c.base_name {
        parts.insert(0, format!("use: {}", quote(name)));
    }
    format!("{{{}}}", parts.join(", "))
}

/// The top-level `checks` section: each named check that a server uses, once.
pub(super) fn named_checks<'a>(backends: impl Iterator<Item = &'a Backend>) -> String {
    let mut named: BTreeMap<&str, &HealthCheck> = BTreeMap::new();
    for c in backends.filter_map(|b| b.check.as_ref()) {
        if let (Some(name), Some(base)) = (&c.base_name, &c.base) {
            named.entry(name.as_str()).or_insert(base.as_ref());
        }
    }
    if named.is_empty() {
        return String::new();
    }
    let mut out = String::from("checks:\n");
    for (name, h) in named {
        let _ = writeln!(out, "  {}: {}", quote(name), health(h, false));
    }
    out
}

/// The values that a server has of its own, when they differ from the route's.
fn own_values(c: &ServerCheck) -> Vec<String> {
    let observe = c.observe.map(|o| match o {
        None => "off".to_string(),
        Some(m) => observe(m).to_string(),
    });
    let agent = c.agent.as_ref().map(|a| match a {
        None => "off".to_string(),
        Some(a) => agent(a),
    });
    [
        observe.map(|v| format!("observe: {v}")),
        c.h2.map(|v| format!("h2: {v}")),
        c.error_limit.map(|v| format!("error_limit: {v}")),
        c.on_error.map(|v| format!("on_error: {}", on_error(v))),
        c.init_state.map(|v| format!("init_state: {}", init_state(v))),
        agent.map(|v| format!("agent: {v}")),
    ]
    .into_iter()
    .flatten()
    .collect()
}

/// The keys that a route and a server both have.
fn check_parts(c: &ServerCheck) -> Vec<String> {
    let parts = [
        c.port.map(|v| format!("port: {v}")),
        c.addr.map(|v| format!("addr: {}", quote(&v.to_string()))),
        c.tls.map(|v| format!("tls: {v}")),
        c.send_proxy.map(|v| format!("send_proxy: {v}")),
        c.socks4.map(|v| format!("socks4: {v}")),
        c.sni.as_ref().map(|v| format!("sni: {}", quote(v))),
        c.alpn.as_ref().map(|v| format!("alpn: {}", quote(v))),
        c.reuse.map(|v| format!("reuse: {v}")),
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
    let mut s = String::from("{");
    if let Some(addr) = &a.addr {
        let _ = write!(s, "addr: {}, ", quote(&addr.to_string()));
    }
    let _ = write!(s, "port: {}, inter: {}", a.port, ms(a.inter));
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
        HttpTest::Header { name, value, whole } => {
            let key = |key: &str, p: &Pattern| format!("{key}{}: {}", p.how.suffix(), quote(&p.text));
            let mut keys = vec![key("name", name)];
            keys.extend(value.as_ref().map(|v| key("value", v)));
            keys.extend(whole.then(|| "whole: true".to_string()));
            ("header", format!("{{{}}}", keys.join(", ")))
        }
    };
    let key = if r.negate { quote(&format!("!{key}")) } else { key.to_string() };
    with_comment(&key, &value, r.comment.as_deref(), &opts_keys(&r.opts))
}

/// The keys of the options of an expect rule that are not the default.
fn opts_keys(o: &ExpectOpts) -> Vec<String> {
    let min = o.min_recv.map(|n| format!("min_recv: {n}"));
    let drains = [("on_match: drain", o.drain_on_match), ("on_mismatch: drain", o.drain_on_mismatch)];
    min.into_iter().chain(drains.into_iter().filter(|d| d.1).map(|d| d.0.to_string())).collect()
}

/// `{key: value, comment: ..., <extra>}`.
fn with_comment(key: &str, value: &str, comment: Option<&str>, extra: &[String]) -> String {
    let mut parts = vec![format!("{key}: {value}")];
    if let Some(c) = comment {
        parts.push(format!("comment: {}", quote(c)));
    }
    parts.extend(extra.iter().cloned());
    format!("{{{}}}", parts.join(", "))
}

fn ranges(list: &[(u16, u16)]) -> String {
    list.iter()
        .map(|(lo, hi)| if lo == hi { lo.to_string() } else { format!("{lo}-{hi}") })
        .collect::<Vec<_>>()
        .join(", ")
}

/// The steps of a TCP check, the comment of a `send` beside it.
fn steps(all: &[TcpStep]) -> Vec<String> {
    let mut said = None;
    let mut out = Vec::new();
    for s in all {
        if let TcpStep::Comment(text) = s {
            said = Some(text);
            continue;
        }
        let written = step(s);
        out.push(match said.take() {
            Some(text) => format!("{}, comment: {}}}", written.trim_end_matches('}'), quote(text)),
            None => written,
        });
    }
    out
}

fn step(s: &TcpStep) -> String {
    match s {
        TcpStep::Comment(_) => String::new(),
        TcpStep::Send(bytes) => format!("{{send: {}}}", quote(&escape(bytes))),
        // The decoder reads the escapes of send_fmt, as those of send.
        TcpStep::SendFmt(f) => format!("{{send_fmt: {}}}", quote(&escape(f.as_bytes()))),
        TcpStep::SendBinaryFmt(f) => format!("{{send_binary_fmt: {}}}", quote(f)),
        TcpStep::Var(a) => var_step(a),
        TcpStep::Expect(want, comment, opts) => {
            let (key, value) = tcp_want(want);
            format!("{{expect: {}}}", with_comment(&key, &value, comment.as_deref(), &opts_keys(opts)))
        }
    }
}

/// The key of a match and its value.
fn tcp_want(want: &TcpExpect) -> (String, String) {
    match want {
        TcpExpect::Not(want) => {
            let (key, value) = tcp_want(want);
            (quote(&format!("!{key}")), value)
        }
        TcpExpect::RString(re) => ("rstring".into(), quote(re)),
        TcpExpect::RBinary(re) => ("rbinary".into(), quote(re)),
        TcpExpect::StringLf(f) => ("string-lf".into(), quote(f)),
        TcpExpect::BinaryLf(f) => ("binary-lf".into(), quote(f)),
        // The text of `string` is taken as it is written.
        TcpExpect::String(b) if b.iter().all(|c| matches!(c, 0x20..=0x7e)) => ("string".into(), quote(&String::from_utf8_lossy(b))),
        TcpExpect::String(b) | TcpExpect::Binary(b) => ("binary".into(), quote(&b.iter().map(|x| format!("{x:02x}")).collect::<String>())),
    }
}

/// `set_var` or `unset_var` as a step, or as an item of `vars`.
pub(super) fn var_step(a: &VarAction) -> String {
    match a {
        VarAction::Unset { name } => format!("{{unset_var: {}}}", quote(name)),
        VarAction::Set { name, conds, value } => {
            let (key, text) = match value {
                VarValue::Expr(t) => ("expr", t),
                VarValue::Fmt(t) => ("fmt", t),
            };
            let mut out = format!("{{set_var: {{name: {}, {key}: {}", quote(name), quote(text));
            if !conds.is_empty() {
                let names: Vec<&str> = conds.iter().map(|c| var_cond(*c)).collect();
                let _ = write!(out, ", cond: [{}]", names.join(", "));
            }
            out.push_str("}}");
            out
        }
    }
}

fn var_cond(c: VarCond) -> &'static str {
    match c {
        VarCond::IfExists => "ifexists",
        VarCond::IfNotExists => "ifnotexists",
        VarCond::IfSet => "ifset",
        VarCond::IfNotSet => "ifnotset",
        VarCond::IfEmpty => "ifempty",
        VarCond::IfNotEmpty => "ifnotempty",
        VarCond::IfGt => "ifgt",
        VarCond::IfLt => "iflt",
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
