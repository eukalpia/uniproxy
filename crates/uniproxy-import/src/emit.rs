//! Запись YAML в формате UniProxy из типизированной модели. Все строки в кавычках,
//! Fixed field order, so the output is deterministic. Default values are not written.

mod health;
mod listen;
mod persist;
mod site_opts;

use crate::routes::Built;
use crate::time::format_ms;
use std::fmt::Write;
use uniproxy_config::model::{
    Action, Address, Backend, Balance, Compress, CompressAlgo, HashConfig, HashFunction, HashMethod, HeaderRules,
    NamedText, PathMatch, Period, ProxyProtocol, RateKey, RateLimit, Route, RuleText, Site, SiteCache, TcpListener, TcpTimeouts,
    Timeouts, TlsMode, UserPassword, UserlistDef, ValueMatch,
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

fn hash(h: &HashConfig) -> String {
    let method = match h.method {
        HashMethod::Rendezvous => "rendezvous",
        HashMethod::MapBased => "map-based",
        HashMethod::Consistent => "consistent",
    };
    let function = match h.function {
        HashFunction::Sdbm => "sdbm",
        HashFunction::Djb2 => "djb2",
        HashFunction::Wt6 => "wt6",
        HashFunction::Crc32 => "crc32",
        HashFunction::None => "none",
    };
    let factor = h.balance_factor.map_or(String::new(), |f| format!(", balance_factor: {f}"));
    format!("{{method: {method}, function: {function}, avalanche: {}{factor}}}", h.avalanche)
}

fn balance(b: &Balance) -> String {
    match b {
        Balance::RoundRobin => "round-robin".into(),
        Balance::LeastConn => "least-conn".into(),
        Balance::Random => "random".into(),
        Balance::Source => "source".into(),
        Balance::Uri(_) => "uri".into(),
        Balance::RandomDraws(n) => format!("random draws {n}"),
        Balance::Header(name) => format!("header:{name}"),
        Balance::HeaderDomain(name) => format!("hdr({name}) use_domain_only"),
        Balance::UrlParam(name) => format!("url_param:{name}"),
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

/// Backends of a route. The short form is used only for an address with default settings.
fn backends(list: &[Backend]) -> String {
    let items: Vec<String> = list
        .iter()
        .map(|b| {
            let plain = b.weight == 1
                && !b.backup
                && b.max_connections.is_none()
                && !b.tls
                && !b.http2
                && b.slowstart.is_none()
                && b.name.is_none()
                && b.minconn.is_none()
                && b.cookie.is_none();
            if plain {
                quote(&addr(&b.addr))
            } else {
                let mut s = format!("{{addr: {}, weight: {}, backup: {}", quote(&addr(&b.addr)), b.weight, b.backup);
                if let Some(m) = b.max_connections {
                    let _ = write!(s, ", max_connections: {m}");
                }
                if b.tls {
                    s.push_str(", tls: true");
                }
                if b.http2 {
                    s.push_str(", http2: true");
                }
                if let Some(d) = b.slowstart {
                    let _ = write!(s, ", slowstart: {}", quote(&format_ms(d.as_millis() as u64)));
                }
                if let Some(n) = &b.name {
                    let _ = write!(s, ", name: {}", quote(n));
                }
                if let Some(m) = b.minconn {
                    let _ = write!(s, ", minconn: {m}");
                }
                if let Some(c) = &b.cookie {
                    let _ = write!(s, ", cookie: {}", quote(c));
                }
                s.push('}');
                s
            }
        })
        .collect();
    format!("[{}]", items.join(", "))
}

fn timeouts(t: &Timeouts) -> String {
    let ms = |d: std::time::Duration| quote(&format_ms(d.as_millis() as u64));
    let mut out = format!(
        "{{connect: {}, request: {}, idle: {}, queue: {}, tarpit: {}",
        ms(t.connect),
        ms(t.request),
        ms(t.idle),
        ms(t.queue),
        ms(t.tarpit)
    );
    if let Some(d) = t.tunnel {
        let _ = write!(out, ", tunnel: {}", ms(d));
    }
    out.push('}');
    out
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

fn rule_list(out: &mut String, indent: &str, key: &str, items: &[RuleText]) {
    if items.is_empty() {
        return;
    }
    let _ = writeln!(out, "{indent}{key}:");
    for r in items {
        let _ = writeln!(out, "{indent}  - {}", quote(&r.text));
    }
}

/// `acls: { имя: тело }` блоком, с именем в кавычках.
fn acl_block(out: &mut String, indent: &str, acls: &[NamedText]) {
    if acls.is_empty() {
        return;
    }
    let _ = writeln!(out, "{indent}acls:");
    // The lines of one ACL are next to each other.
    for lines in acls.chunk_by(|a, b| a.name == b.name) {
        let bodies: Vec<String> = lines.iter().map(|a| quote(&a.body.text)).collect();
        let _ = match bodies.as_slice() {
            [one] => writeln!(out, "{indent}  {}: {one}", quote(&lines[0].name)),
            many => writeln!(out, "{indent}  {}: [{}]", quote(&lines[0].name), many.join(", ")),
        };
    }
}

fn size(bytes: u64) -> String {
    const G: u64 = 1 << 30;
    const M: u64 = 1 << 20;
    const K: u64 = 1 << 10;
    if bytes.is_multiple_of(G) {
        format!("{}g", bytes / G)
    } else if bytes.is_multiple_of(M) {
        format!("{}m", bytes / M)
    } else if bytes.is_multiple_of(K) {
        format!("{}k", bytes / K)
    } else {
        format!("{bytes}b")
    }
}

fn compress(c: &Compress) -> String {
    let algos: Vec<&str> = c
        .algorithms
        .iter()
        .map(|a| match a {
            CompressAlgo::Brotli => "br",
            CompressAlgo::Gzip => "gzip",
            CompressAlgo::Deflate => "deflate",
        })
        .collect();
    let mut parts = vec![format!("algorithms: [{}]", algos.join(", "))];
    if !c.types.is_empty() {
        let items: Vec<String> = c.types.iter().map(|t| quote(t)).collect();
        parts.push(format!("types: [{}]", items.join(", ")));
    }
    parts.push(format!("min_size: {}", size(c.min_size.0)));
    if let Some(l) = c.level {
        parts.push(format!("level: {l}"));
    }
    format!("{{{}}}", parts.join(", "))
}

fn cache(c: &SiteCache) -> String {
    format!(
        "{{size: {}, max_object: {}, max_age: {}, vary: {}}}",
        size(c.size.0),
        size(c.max_object.0),
        quote(&format_ms(c.max_age.as_millis() as u64)),
        c.vary
    )
}

fn userlist(out: &mut String, l: &UserlistDef) {
    let _ = writeln!(out, "  {}:", quote(&l.name));
    for u in &l.users {
        let groups = if u.groups.is_empty() {
            String::new()
        } else {
            let items: Vec<String> = u.groups.iter().map(|g| quote(g)).collect();
            format!(", groups: [{}]", items.join(", "))
        };
        let value = match (&u.password, u.groups.is_empty()) {
            (UserPassword::Hash(h), true) => quote(h),
            (UserPassword::Hash(h), false) => format!("{{password: {}{groups}}}", quote(h)),
            (UserPassword::Insecure(p), _) => {
                format!("{{insecure_password: {}{groups}}}", quote(p))
            }
        };
        let _ = writeln!(out, "    {}: {value}", quote(&u.name));
    }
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
            if p.hash != HashConfig::default() {
                let _ = writeln!(out, "        hash: {}", hash(&p.hash));
            }
            let _ = writeln!(out, "        health: {}", health::health(&p.health, false));
            let _ = writeln!(out, "        timeouts: {}", timeouts(&p.timeouts));
            if let Some(t) = backend_tls(&p.backend_tls) {
                let _ = writeln!(out, "        backend_tls: {t}");
            }
            if let Some(h) = headers(&r.headers) {
                let _ = writeln!(out, "        headers: {h}");
            }
            persist::route_lines(out, "        ", p);
        }
    }
    rule_list(out, "        ", "http_request", &r.http_request);
    rule_list(out, "        ", "http_response", &r.http_response);
    rule_list(out, "        ", "http_after_response", &r.http_after_response);
}

/// One entry of an `http_errors` section: a file path, or a redirect `{loc, code}`.
fn error_line(e: &uniproxy_config::model::ErrorEntry) -> String {
    match &e.action {
        uniproxy_config::model::ErrorAction::File(p) => format!("{}: {}", quote(&e.code.to_string()), quote(&p.display().to_string())),
        uniproxy_config::model::ErrorAction::Loc { url, code } => {
            format!("{}: {{loc: {}, code: {code}}}", quote(&e.code.to_string()), quote(url))
        }
    }
}

/// Блок сайта, как он выглядит в YAML.
pub(crate) fn site_text(s: &Site) -> String {
    let mut out = String::new();
    site(&mut out, s);
    out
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
    if s.http == uniproxy_config::model::HttpMode::Serve
        && s.tls != uniproxy_config::model::TlsMode::Off
    {
        // HAProxy serves both schemes unless the config says otherwise.
        let _ = writeln!(out, "    http: serve");
    }
    if let Some(r) = &s.rate_limit {
        let _ = writeln!(out, "    rate_limit: {}", quote(&rate(r)));
    }
    acl_block(out, "    ", &s.acls);
    rule_list(out, "    ", "http_request", &s.http_request);
    rule_list(out, "    ", "http_response", &s.http_response);
    rule_list(out, "    ", "http_after_response", &s.http_after_response);
    if let Some(c) = &s.compress {
        let _ = writeln!(out, "    compress: {}", compress(c));
    }
    if let Some(c) = &s.cache {
        let _ = writeln!(out, "    cache: {}", cache(c));
    }
    if s.tarpit != Timeouts::DEFAULT_TARPIT {
        let _ = writeln!(out, "    timeouts: {{tarpit: {}}}", quote(&format_ms(s.tarpit.as_millis() as u64)));
    }
    site_opts::site_lines(out, "    ", s);
    let _ = writeln!(out, "    routes:");
    for r in &s.routes {
        route(out, r);
    }
}

fn tcp(out: &mut String, l: &TcpListener) {
    let _ = writeln!(out, "  - listen: {}", listen::tcp_listen(&l.listen, &l.listen_opts));
    let _ = writeln!(out, "    to: {}", backends(&l.backends));
    let _ = writeln!(out, "    balance: {}", quote(&balance(&l.balance)));
    let _ = writeln!(out, "    health: {}", health::health(&l.health, true));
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
    acl_block(out, "    ", &l.acls);
    rule_list(out, "    ", "tcp_request", &l.tcp_request);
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
pub fn render(built: &Built) -> String {
    let mut out = String::new();
    out.push_str(&listen::listen(&built.http, &built.https, &built.http_opts, &built.https_opts));
    if let Some(t) = listen::tls(built.tls_min) {
        out.push_str(&t);
    }
    if let Some(l) = listen::limits(built.max_connections, built.header_timeout) {
        out.push_str(&l);
    }
    if let Some(l) = listen::log(&built.log) {
        out.push_str(&l);
    }
    if !built.sites.is_empty() {
        let _ = writeln!(out, "sites:");
        for s in &built.sites {
            site(&mut out, s);
        }
    }
    if !built.tcp.is_empty() {
        let _ = writeln!(out, "tcp:");
        for l in &built.tcp {
            tcp(&mut out, l);
        }
    }
    if !built.userlists.is_empty() {
        let _ = writeln!(out, "userlists:");
        for l in &built.userlists {
            userlist(&mut out, l);
        }
    }
    if !built.http_errors.is_empty() {
        let _ = writeln!(out, "http_errors:");
        for e in &built.http_errors {
            let _ = writeln!(out, "  {}:", quote(&e.name));
            for entry in &e.entries {
                let _ = writeln!(out, "    {}", error_line(entry));
            }
        }
    }
    out
}
