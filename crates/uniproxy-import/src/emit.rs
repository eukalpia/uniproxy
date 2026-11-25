//! Запись YAML в формате UniProxy из типизированной модели. Все строки в кавычках,
//! порядок полей фиксирован: вывод детерминирован.

use crate::time::format_ms;
use std::fmt::Write;
use uniproxy_config::model::{
    Action, Address, Backend, Balance, HeaderRules, HealthCheck, PathMatch, Period, ProxyProtocol,
    RateKey, RateLimit, Route, Site, TcpListener, TcpTimeouts, Timeouts, TlsMode, ValueMatch,
};

/// Строка YAML в двойных кавычках с экранированием.
pub fn quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub fn addr(a: &Address) -> String {
    match a {
        Address::Any { port } => format!(":{port}"),
        Address::Ip(sa) => sa.to_string(),
        Address::Name { host, port } => format!("{host}:{port}"),
        Address::Unix(path) => format!("unix:{}", path.display()),
    }
}

fn balance(b: &Balance) -> String {
    match b {
        Balance::RoundRobin => "round-robin".into(),
        Balance::LeastConn => "least-conn".into(),
        Balance::Random => "random".into(),
        Balance::Source => "source".into(),
        Balance::Uri => "uri".into(),
        Balance::Header(name) => format!("header:{name}"),
        Balance::First => "first".into(),
    }
}

fn rate(r: &RateLimit) -> String {
    let unit = match r.period {
        Period::Second => "s",
        Period::Minute => "m",
        Period::Hour => "h",
    };
    let key = match &r.key {
        RateKey::Ip => "ip".to_string(),
        RateKey::Header(name) => format!("header:{name}"),
    };
    format!("{}/{unit} per {key}", r.count)
}

fn path(p: &PathMatch) -> String {
    match p {
        PathMatch::Exact(s) => s.clone(),
        PathMatch::Prefix(s) if s.is_empty() => "/*".into(),
        PathMatch::Prefix(s) => format!("{s}/*"),
    }
}

fn value_match(v: &ValueMatch) -> String {
    match v {
        ValueMatch::Present => quote("*"),
        ValueMatch::Exact(s) => quote(s),
    }
}

fn backends(list: &[Backend]) -> String {
    let items: Vec<String> = list
        .iter()
        .map(|b| {
            if b.weight == 1 && !b.backup && b.max_connections.is_none() && !b.tls {
                quote(&addr(&b.addr))
            } else {
                let mut s = format!("{{addr: {}, weight: {}, backup: {}", quote(&addr(&b.addr)), b.weight, b.backup);
                if let Some(m) = b.max_connections {
                    let _ = write!(s, ", max_connections: {m}");
                }
                if b.tls {
                    s.push_str(", tls: true");
                }
                s.push('}');
                s
            }
        })
        .collect();
    format!("[{}]", items.join(", "))
}

fn health(h: &HealthCheck, tcp: bool) -> String {
    if !h.enabled {
        return "off".into();
    }
    let mut out = String::from("{");
    if !tcp {
        let path = h.path.clone().unwrap_or_else(|| "/".into());
        let _ = write!(out, "path: {}, ", quote(&path));
    }
    let _ = write!(
        out,
        "every: {}, timeout: {}, rise: {}, fall: {}}}",
        quote(&format_ms(h.every.as_millis() as u64)),
        quote(&format_ms(h.timeout.as_millis() as u64)),
        h.rise,
        h.fall
    );
    out
}

fn timeouts(t: &Timeouts) -> String {
    format!(
        "{{connect: {}, request: {}, idle: {}, queue: {}}}",
        quote(&format_ms(t.connect.as_millis() as u64)),
        quote(&format_ms(t.request.as_millis() as u64)),
        quote(&format_ms(t.idle.as_millis() as u64)),
        quote(&format_ms(t.queue.as_millis() as u64))
    )
}

/// `backend_tls`, only when it differs from the default.
fn backend_tls(t: &uniproxy_config::model::BackendTls) -> Option<String> {
    if *t == uniproxy_config::model::BackendTls::default() {
        return None;
    }
    let mut parts = vec![format!("verify: {}", t.verify)];
    if let Some(ca) = &t.ca {
        parts.push(format!("ca: {}", quote(&ca.display().to_string())));
    }
    if let Some(sni) = &t.sni {
        parts.push(format!("sni: {}", quote(sni)));
    }
    Some(format!("{{{}}}", parts.join(", ")))
}

fn headers(h: &HeaderRules) -> Option<String> {
    if h.set.is_empty() && h.remove.is_empty() {
        return None;
    }
    let mut parts = Vec::new();
    if !h.set.is_empty() {
        let items: Vec<String> = h
            .set
            .iter()
            .map(|(k, v)| format!("{}: {}", quote(k), quote(v)))
            .collect();
        parts.push(format!("set: {{{}}}", items.join(", ")));
    }
    if !h.remove.is_empty() {
        let items: Vec<String> = h.remove.iter().map(|k| quote(k)).collect();
        parts.push(format!("remove: [{}]", items.join(", ")));
    }
    Some(format!("{{{}}}", parts.join(", ")))
}

fn route(out: &mut String, r: &Route) {
    let _ = writeln!(out, "      - path: {}", quote(&path(&r.matcher.path)));
    if !r.matcher.methods.is_empty() {
        let items: Vec<String> = r.matcher.methods.iter().map(|m| quote(m)).collect();
        let _ = writeln!(out, "        methods: [{}]", items.join(", "));
    }
    if !r.matcher.headers.is_empty() {
        let items: Vec<String> = r
            .matcher
            .headers
            .iter()
            .map(|(k, v)| format!("{}: {}", quote(k), value_match(v)))
            .collect();
        let _ = writeln!(out, "        header: {{{}}}", items.join(", "));
    }
    match &r.action {
        Action::Redirect(rd) => {
            let _ = writeln!(
                out,
                "        redirect: {{to: {}, code: {}}}",
                quote(&rd.to),
                rd.code
            );
        }
        Action::Proxy(p) => {
            let _ = writeln!(out, "        to: {}", backends(&p.backends));
            let _ = writeln!(out, "        balance: {}", quote(&balance(&p.balance)));
            let _ = writeln!(out, "        health: {}", health(&p.health, false));
            let _ = writeln!(out, "        timeouts: {}", timeouts(&p.timeouts));
            if let Some(t) = backend_tls(&p.backend_tls) {
                let _ = writeln!(out, "        backend_tls: {t}");
            }
            if let Some(h) = headers(&r.headers) {
                let _ = writeln!(out, "        headers: {h}");
            }
        }
    }
}

fn site(out: &mut String, s: &Site) {
    let _ = writeln!(out, "  {}:", quote(&s.host));
    match &s.tls {
        TlsMode::Off => {
            let _ = writeln!(out, "    tls: off");
        }
        TlsMode::Auto => {
            let _ = writeln!(out, "    tls: auto");
        }
        TlsMode::Manual { cert, key } => {
            let _ = writeln!(
                out,
                "    tls: {{cert: {}, key: {}}}",
                quote(&cert.display().to_string()),
                quote(&key.display().to_string())
            );
        }
    }
    if s.http == uniproxy_config::model::HttpMode::Serve && s.tls != uniproxy_config::model::TlsMode::Off {
        // HAProxy serves both schemes unless the config says otherwise.
        let _ = writeln!(out, "    http: serve");
    }
    if let Some(r) = &s.rate_limit {
        let _ = writeln!(out, "    rate_limit: {}", quote(&rate(r)));
    }
    let _ = writeln!(out, "    routes:");
    for r in &s.routes {
        route(out, r);
    }
}

fn tcp(out: &mut String, l: &TcpListener) {
    let _ = writeln!(out, "  - listen: {}", quote(&addr(&l.listen)));
    let _ = writeln!(out, "    to: {}", backends(&l.backends));
    let _ = writeln!(out, "    balance: {}", quote(&balance(&l.balance)));
    let _ = writeln!(out, "    health: {}", health(&l.health, true));
    let t: &TcpTimeouts = &l.timeouts;
    let _ = writeln!(
        out,
        "    timeouts: {{connect: {}, idle: {}, queue: {}}}",
        quote(&format_ms(t.connect.as_millis() as u64)),
        quote(&format_ms(t.idle.as_millis() as u64)),
        quote(&format_ms(t.queue.as_millis() as u64))
    );
    if let Some(t) = backend_tls(&l.backend_tls) {
        let _ = writeln!(out, "    backend_tls: {t}");
    }
    let _ = writeln!(out, "    accept_proxy: {}", l.accept_proxy);
    let sp = match l.send_proxy {
        ProxyProtocol::Off => "off",
        ProxyProtocol::V1 => "v1",
        ProxyProtocol::V2 => "v2",
    };
    let _ = writeln!(out, "    send_proxy: {sp}");
    let _ = writeln!(out, "    max_connections: {}", l.max_connections);
    let _ = writeln!(out, "    retries: {}", l.retries);
}

/// Полный YAML без шапки. Шапку с предупреждениями добавляет вызывающий код.
pub fn render(http: &Address, https: &Address, sites: &[Site], tcps: &[TcpListener]) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "listen: {{http: {}, https: {}}}",
        quote(&addr(http)),
        quote(&addr(https))
    );
    if !sites.is_empty() {
        let _ = writeln!(out, "sites:");
        for s in sites {
            site(&mut out, s);
        }
    }
    if !tcps.is_empty() {
        let _ = writeln!(out, "tcp:");
        for l in tcps {
            tcp(&mut out, l);
        }
    }
    out
}
