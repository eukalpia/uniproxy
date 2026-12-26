//! Запись YAML в формате UniProxy из типизированной модели. Все строки в кавычках,
//! Fixed field order, so the output is deterministic. Default values are not written.

mod backend;
mod dns;
mod health;
mod rules;
mod limits;
mod listen;
mod persist;
mod run;
mod server_socket;
mod site_opts;
mod spoe;
mod stats_page;
mod stick;

use self::backend::{backend_tls, backends};
use self::server_socket::server_socket;
use self::rules::{acl_block, headers, rule_list};
use crate::routes::Built;
use crate::time::format_ms;
use std::fmt::Write;
use uniproxy_config::model::{
    Affinity, NodeKey,
    Action, Address, Balance, ByName, Compress, CompressAlgo, Decompress, Dns, EmailAlerts, Opening, FastcgiAppDef, FastcgiSource, FastcgiUse,
    HashConfig, HashFunction, HashMethod, MailersDef, PathMatch, Route, Site, SiteCache,
    SyslogLevel, TcpClientTimeouts, TcpListener, TcpPool, TcpRoute, TcpTimeouts, Timeouts, TlsMode, TlsPolicy, UserPassword, UserlistDef, ValueMatch,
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
            // YAML reads the first two as line breaks too, and nobody sees a byte order mark.
            '\u{2028}' | '\u{2029}' | '\u{FEFF}' => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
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
    a.to_string()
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
    let mut factor = h.balance_factor.map_or(String::new(), |f| format!(", balance_factor: {f}"));
    let key = match h.key {
        NodeKey::Name => None,
        NodeKey::Id => Some("id"),
        NodeKey::Id32 => Some("id32"),
        NodeKey::Guid => Some("guid"),
        NodeKey::Addr => Some("addr"),
        NodeKey::AddrPort => Some("addr-port"),
    };
    factor.extend(key.map(|key| format!(", key: {key}")));
    factor.push_str(match h.affinity {
        Affinity::MaxConn => "",
        Affinity::Always => ", affinity: always",
        Affinity::MaxQueue => ", affinity: maxqueue",
    });
    format!("{{method: {method}, function: {function}, avalanche: {}{factor}}}", h.avalanche)
}

fn balance(b: &Balance) -> String {
    match b {
        Balance::RoundRobin => "round-robin".into(),
        Balance::LeastConn => "least-conn".into(),
        Balance::Random => "random".into(),
        Balance::Source => "source".into(),
        Balance::StaticRr => "static-rr".into(),
        Balance::Hash(expr) => format!("hash {expr}"),
        Balance::RdpCookie(name) if name == "mstshash" => "rdp-cookie".into(),
        Balance::RdpCookie(name) => format!("rdp-cookie({name})"),
        Balance::Uri(o) => {
            let mut s = String::from("uri");
            for (name, n) in [("len", o.len), ("depth", o.depth)] {
                if let Some(n) = n {
                    s.push_str(&format!(" {name} {n}"));
                }
            }
            for (name, on) in [("whole", o.whole), ("path-only", o.path_only)] {
                if on {
                    s.push_str(&format!(" {name}"));
                }
            }
            s
        }
        Balance::RandomDraws(n) => format!("random draws {n}"),
        Balance::Header(name) => format!("header:{name}"),
        Balance::HeaderDomain(name) => format!("hdr({name}) use_domain_only"),
        Balance::UrlParam(name) => format!("url_param:{name}"),
        Balance::First => "first".into(),
    }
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
    let optional = [("client", t.client), ("tunnel", t.tunnel), ("client_fin", t.client_fin), ("server_fin", t.server_fin)];
    out.push_str(&set_timeouts(&optional));
    out.push_str(&independent(t.client_independent, t.server_independent));
    out.push('}');
    out
}

/// `option independent-streams` of the two sides, where it is on.
fn independent(client: bool, server: bool) -> String {
    let all = [(", client_independent: true", client), (", server_independent: true", server)];
    all.into_iter().filter(|(_, on)| *on).map(|(text, _)| text).collect()
}

/// `, name: time` of those that are set.
fn set_timeouts(all: &[(&str, Option<std::time::Duration>)]) -> String {
    all.iter().filter_map(|(name, d)| Some(format!(", {name}: {}", quote(&format_ms((*d)?.as_millis() as u64))))).collect()
}

pub(super) fn size(bytes: u64) -> String {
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

fn algo_name(a: CompressAlgo) -> &'static str {
    match a {
        CompressAlgo::Brotli => "br",
        CompressAlgo::Gzip => "gzip",
        CompressAlgo::Deflate => "deflate",
    }
}

fn compress(c: &Compress) -> String {
    let mut parts = vec![if c.algorithms.is_empty() {
        "algorithms: off".to_string()
    } else {
        let algos: Vec<&str> = c.algorithms.iter().map(|a| algo_name(*a)).collect();
        format!("algorithms: [{}]", algos.join(", "))
    }];
    if !c.types.is_empty() {
        let items: Vec<String> = c.types.iter().map(|t| quote(t)).collect();
        parts.push(format!("types: [{}]", items.join(", ")));
    }
    parts.push(format!("min_size: {}", size(c.min_size.0)));
    if let Some(l) = c.level {
        parts.push(format!("level: {l}"));
    }
    if c.offload {
        parts.push("offload: true".to_string());
    }
    if let Some(a) = c.requests {
        parts.push(format!("requests: {}", algo_name(a)));
    }
    format!("{{{}}}", parts.join(", "))
}

fn decompress(d: &Decompress) -> String {
    let opening = |o: Opening| match o {
        Opening::Off => "off",
        Opening::Auto => "auto",
        Opening::Always => "always",
    };
    let algos: Vec<&str> = d.algorithms.iter().map(|a| algo_name(*a)).collect();
    let ratio = d.max_ratio.map_or("off".to_string(), |n| n.to_string());
    format!(
        "{{request: {}, response: {}, algorithms: [{}], max_ratio: {ratio}}}",
        opening(d.request),
        opening(d.response),
        algos.join(", ")
    )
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

/// `fastcgi_apps:` — the `fcgi-app` sections.
fn fastcgi_apps(out: &mut String, apps: &[FastcgiAppDef]) {
    let _ = writeln!(out, "fastcgi_apps:");
    for a in apps {
        let _ = writeln!(out, "  {}:", quote(&a.name));
        let _ = writeln!(out, "    docroot: {}", quote(&a.app.docroot));
        if let Some(index) = &a.app.index {
            let _ = writeln!(out, "    index: {}", quote(index));
        }
        if let Some(re) = &a.app.path_info {
            let _ = writeln!(out, "    path_info: {}", quote(re));
        }
        if a.app.log_stderr {
            let _ = writeln!(out, "    log_stderr: true");
        }
        if !a.app.pass_header.is_empty() {
            let _ = writeln!(out, "    pass_header:");
            for h in &a.app.pass_header {
                let _ = writeln!(out, "      - {}", cond_map(&quote(&h.name), &h.cond));
            }
        }
        if !a.app.set_param.is_empty() {
            let _ = writeln!(out, "    set_param:");
            for sp in &a.app.set_param {
                let _ = writeln!(out, "      - {{name: {}, value: {}{}}}", quote(&sp.name), quote(&sp.value), cond_suffix(&sp.cond));
            }
        }
        acl_block(out, "    ", &a.app.acls);
        if !a.app.keep_conn {
            let _ = writeln!(out, "    keep_conn: false");
        }
    }
}

/// `{name: ..., if: ...}` for a pass_header entry.
fn cond_map(name: &str, cond: &Option<String>) -> String {
    format!("{{name: {name}{}}}", cond_suffix(cond))
}

fn cond_suffix(cond: &Option<String>) -> String {
    match cond.as_deref().and_then(split_cond) {
        None => String::new(),
        Some((how, what)) => format!(", {how}: {}", quote(what)),
    }
}

fn split_cond(text: &str) -> Option<(&str, &str)> {
    let (how, rest) = text.split_once(char::is_whitespace)?;
    let what = rest.trim_start();
    (!what.is_empty()).then_some((how, what))
}

/// `id` and `guid` of a proxy, when they are written: the automatic ones are the loader's.
fn ident_lines(out: &mut String, indent: &str, i: &uniproxy_config::model::Ident) {
    if i.id_at.is_some() {
        let _ = writeln!(out, "{indent}id: {}", i.id);
    }
    if let Some(g) = &i.guid {
        let _ = writeln!(out, "{indent}guid: {}", quote(&g.value));
    }
}

fn route(out: &mut String, r: &Route) {
    let _ = writeln!(out, "      - path: {}", quote(&path(&r.matcher.path)));
    if let Some(name) = &r.name {
        let _ = writeln!(out, "        name: {}", quote(&name.name));
    }
    match r.by_name {
        ByName::No => {}
        ByName::Yes => _ = writeln!(out, "        by_name: true"),
        ByName::Only => _ = writeln!(out, "        by_name: only"),
    }
    if let Some((word, cond)) = r.matcher.cond.as_ref().and_then(|c| split_cond(&c.text)) {
        let _ = writeln!(out, "        {word}: {}", quote(cond));
    }
    if let Action::Proxy(p) = &r.action {
        ident_lines(out, "        ", &p.ident);
    }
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
        Action::Use(name) => {
            let _ = writeln!(out, "        use_route: {}", quote(&name.text));
        }
        Action::Stats(page) => {
            let _ = writeln!(out, "        stats: {}", stats_page::page(page));
        }
        Action::Redirect(rd) => {
            let _ = writeln!(
                out,
                "        redirect: {{to: {}, code: {}}}",
                quote(&rd.to),
                rd.code
            );
        }
        Action::Proxy(p) => {
            if let Some(FastcgiUse { source: FastcgiSource::Named(name), .. }) = &p.fastcgi {
                let _ = writeln!(out, "        fastcgi: {}", quote(name));
            }
            let _ = writeln!(out, "        to: {}", backends(&p.backends));
            let _ = writeln!(out, "        balance: {}", quote(&balance(&p.balance)));
            if p.hash != HashConfig::default() {
                let _ = writeln!(out, "        hash: {}", hash(&p.hash));
            }
            let _ = writeln!(out, "        health: {}", health::health(&p.health, false));
            if let Some(a) = &p.alerts {
                let _ = writeln!(out, "        alerts: {}", alerts(a));
            }
            let _ = writeln!(out, "        timeouts: {}", timeouts(&p.timeouts));
            if let Some(t) = backend_tls(&p.backend_tls) {
                let _ = writeln!(out, "        backend_tls: {t}");
            }
            if let Some(s) = server_socket(&p.server_socket) {
                let _ = writeln!(out, "        server_socket: {s}");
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
    spoe::attach_list(out, "        ", &r.spoe);
}

/// The `peers` sections: their members, and the local one when the global section names it.
fn peers(out: &mut String, list: &[uniproxy_config::model::PeersDef]) {
    let _ = writeln!(out, "peers:");
    for p in list {
        let _ = writeln!(out, "  {}:", quote(&p.name));
        if let Some(l) = &p.localpeer {
            let _ = writeln!(out, "    localpeer: {}", quote(l));
        }
        if p.shards > 0 {
            let _ = writeln!(out, "    shards: {}", p.shards);
        }
        if let Some(t) = &p.tls {
            let _ = writeln!(out, "    tls: {{cert: {}, key: {}, ca: {}, any_name: {}}}", quote(&t.cert.display().to_string()), quote(&t.key.display().to_string()), quote(&t.ca.display().to_string()), t.any_name);
        }
        let _ = writeln!(out, "    members:");
        for m in &p.members {
            let addr = match &m.address {
                uniproxy_config::model::Address::Ip(a) => a.to_string(),
                uniproxy_config::model::Address::Any { port } => format!(":{port}"),
                uniproxy_config::model::Address::Name { host, port } => format!("{host}:{port}"),
                uniproxy_config::model::Address::Unix(_) => continue,
            };
            if m.shard > 0 {
                let _ = writeln!(out, "      {}: {{address: {}, shard: {}}}", quote(&m.name), quote(&addr), m.shard);
            } else {
                let _ = writeln!(out, "      {}: {{address: {}}}", quote(&m.name), quote(&addr));
            }
        }
    }
}

/// The `mailers` sections: their servers, and the time for a dialogue with one of them.
fn mailers(out: &mut String, list: &[MailersDef]) {
    let _ = writeln!(out, "mailers:");
    for m in list {
        let _ = writeln!(out, "  {}:", quote(&m.name));
        let servers: Vec<String> = m.servers.iter().map(|s| quote(&addr(s))).collect();
        let _ = writeln!(out, "    servers: [{}]", servers.join(", "));
        let _ = writeln!(out, "    timeout: {}", quote(&format_ms(m.timeout.as_millis() as u64)));
    }
}

/// An `alerts` block in the flow form: all of its keys, so that no route depends on another.
fn alerts(a: &EmailAlerts) -> String {
    let to: Vec<String> = a.to.iter().map(|t| quote(t)).collect();
    let level = match a.level {
        SyslogLevel::Emerg => "emerg",
        SyslogLevel::Alert => "alert",
        SyslogLevel::Crit => "crit",
        SyslogLevel::Err => "err",
        SyslogLevel::Warning => "warning",
        SyslogLevel::Notice => "notice",
        SyslogLevel::Info => "info",
        SyslogLevel::Debug => "debug",
    };
    let hostname = a.hostname.as_ref().map(|h| format!(", hostname: {}", quote(h))).unwrap_or_default();
    format!(
        "{{mailers: {}, from: {}, to: [{}], level: {}{hostname}}}",
        quote(&a.mailers),
        quote(&a.from),
        to.join(", "),
        quote(level)
    )
}

/// An error page the proxy builds, written as `{text, content_type, headers}`.
fn text_page(content_type: &str, body: &str, headers: &[(String, String)]) -> String {
    let mut out = format!("{{text: {}, content_type: {}", quote(body), quote(content_type));
    if !headers.is_empty() {
        let items: Vec<String> = headers.iter().map(|(k, v)| format!("{}: {}", quote(k), quote(v))).collect();
        let _ = write!(out, ", headers: {{{}}}", items.join(", "));
    }
    out.push('}');
    out
}

/// One entry of an `http_errors` section: a file path, or a redirect `{loc, code}`.
fn error_line(e: &uniproxy_config::model::ErrorEntry) -> String {
    match &e.action {
        uniproxy_config::model::ErrorAction::File(p) => format!("{}: {}", quote(&e.code.to_string()), quote(&p.display().to_string())),
        uniproxy_config::model::ErrorAction::Loc { url, code } => {
            format!("{}: {{loc: {}, code: {code}}}", quote(&e.code.to_string()), quote(url))
        }
        uniproxy_config::model::ErrorAction::Text { content_type, body, headers } => {
            format!("{}: {}", quote(&e.code.to_string()), text_page(content_type, body, headers))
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
    let _ = writeln!(out, "  {}:", quote(&s.key()));
    match &s.tls {
        TlsMode::Off => {
            let _ = writeln!(out, "    tls: off");
        }
        TlsMode::Internal => {
            let _ = writeln!(out, "    tls: internal");
        }
        TlsMode::Auto { section } if section == "default" => {
            let _ = writeln!(out, "    tls: auto");
        }
        TlsMode::Auto { section } => {
            let _ = writeln!(out, "    tls: {{ acme: {} }}", quote(section));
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
    acl_block(out, "    ", &s.acls);
    rule_list(out, "    ", "http_request", &s.http_request);
    rule_list(out, "    ", "http_response", &s.http_response);
    rule_list(out, "    ", "http_after_response", &s.http_after_response);
    spoe::attach_list(out, "    ", &s.spoe);
    if let Some(c) = &s.compress {
        let _ = writeln!(out, "    compress: {}", compress(c));
    }
    if let Some(d) = &s.decompress {
        let _ = writeln!(out, "    decompress: {}", decompress(d));
    }
    if let Some(c) = &s.cache {
        let _ = writeln!(out, "    cache: {}", cache(c));
    }
    if s.tarpit != Timeouts::DEFAULT_TARPIT {
        let _ = writeln!(out, "    timeouts: {{tarpit: {}}}", quote(&format_ms(s.tarpit.as_millis() as u64)));
    }
    site_opts::site_lines(out, "    ", s);
    if let Some(l) = &s.log {
        let _ = writeln!(out, "    log: {}", listen::site_log(l));
    }
    let _ = writeln!(out, "    routes:");
    for r in &s.routes {
        route(out, r);
    }
}

fn tcp(out: &mut String, l: &TcpListener, top: &TlsPolicy) {
    let _ = writeln!(out, "  - listen: {}", listen::tcp_listen(&l.listen, &l.listen_opts));
    if let Some(name) = &l.name {
        let _ = writeln!(out, "    name: {}", quote(name));
    }
    ident_lines(out, "    ", &l.ident);
    let c: &TcpClientTimeouts = &l.client_timeouts;
    if let Some(t) = &l.tls {
        let _ = writeln!(out, "    tls: {}", listen::tcp_tls(t, top));
    }
    acl_block(out, "    ", &l.acls);
    rule_list(out, "    ", "tcp_request", &l.tcp_request);
    rule_list(out, "    ", "tcp_response", &l.tcp_response);
    spoe::attach_list(out, "    ", &l.spoe);
    let _ = writeln!(out, "    accept_proxy: {}", l.accept_proxy.is_on());
    let _ = writeln!(out, "    max_connections: {}", l.max_connections);
    if let Some(n) = l.max_connections_per_second {
        let _ = writeln!(out, "    max_connections_per_second: {n}");
    }
    // The listener's own pool: its `to` is absent when only routes take clients.
    let t: &TcpTimeouts = &l.pool.timeouts;
    let timeouts = format!(
        "{{connect: {}, idle: {}, queue: {}{}}}",
        quote(&format_ms(t.connect.as_millis() as u64)),
        quote(&format_ms(t.idle.as_millis() as u64)),
        quote(&format_ms(t.queue.as_millis() as u64)),
        set_timeouts(&[("client", c.client), ("client_fin", c.client_fin), ("server_fin", t.server_fin)]) + &independent(c.client_independent, t.server_independent)
    );
    pool_keys(out, "    ", &l.pool, &timeouts, !(l.pool.backends.is_empty() && !l.routes.is_empty()));
    if !l.routes.is_empty() {
        let _ = writeln!(out, "    routes:");
        for r in &l.routes {
            tcp_route(out, r);
        }
    }
    if let Some(sl) = &l.log {
        let _ = writeln!(out, "    log: {}", listen::site_log(sl));
    }
    let logging = [("log: false", !l.logging.on && l.log.is_none()), ("dontlog_normal: true", l.logging.dontlog_normal), ("dontlog_null: true", l.logging.dontlog_null)];
    for (line, _) in logging.iter().filter(|(_, set)| *set) {
        let _ = writeln!(out, "    {line}");
    }
}

/// A route: its name, its condition, and its own pool with the keys of a listener's pool.
fn tcp_route(out: &mut String, r: &TcpRoute) {
    let name = r.name.as_deref().unwrap_or_default();
    let _ = writeln!(out, "      - name: {}", quote(name));
    ident_lines(out, "        ", &r.ident);
    if let Some(c) = &r.cond {
        // The configuration keeps `if <expr>` or `unless <expr>`; the key is the first word.
        let (key, expr) = split_cond(&c.text).unwrap_or(("if", &c.text));
        let _ = writeln!(out, "        {key}: {}", quote(expr));
    }
    if let Some(u) = &r.use_route {
        // A route that gives another one's pool: no servers of its own.
        let _ = writeln!(out, "        use_route: {}", quote(&u.text));
        match r.by_name {
            ByName::No => {}
            ByName::Yes => {
                let _ = writeln!(out, "        by_name: true");
            }
            ByName::Only => {
                let _ = writeln!(out, "        by_name: only");
            }
        }
        return;
    }
    match r.by_name {
        ByName::No => {}
        ByName::Yes => {
            let _ = writeln!(out, "        by_name: true");
        }
        ByName::Only => {
            let _ = writeln!(out, "        by_name: only");
        }
    }
    let t: &TcpTimeouts = &r.pool.timeouts;
    let timeouts = format!(
        "{{connect: {}, idle: {}, queue: {}{}}}",
        quote(&format_ms(t.connect.as_millis() as u64)),
        quote(&format_ms(t.idle.as_millis() as u64)),
        quote(&format_ms(t.queue.as_millis() as u64)),
        set_timeouts(&[("server_fin", t.server_fin)]) + &independent(false, t.server_independent)
    );
    pool_keys(out, "        ", &r.pool, &timeouts, true);
}

/// The keys of a pool, at `ind`: its servers (`to`, when asked for), balancing, checks, pins and
/// the server-side timeouts. `timeouts` is the value of the `timeouts` key the caller has built.
fn pool_keys(out: &mut String, ind: &str, p: &TcpPool, timeouts: &str, with_to: bool) {
    if with_to {
        let _ = writeln!(out, "{ind}to: {}", backends(&p.backends));
    }
    let _ = writeln!(out, "{ind}balance: {}", quote(&balance(&p.balance)));
    if p.hash != HashConfig::default() {
        let _ = writeln!(out, "{ind}hash: {}", hash(&p.hash));
    }
    let _ = writeln!(out, "{ind}health: {}", health::health(&p.health, true));
    if let Some(a) = &p.alerts {
        let _ = writeln!(out, "{ind}alerts: {}", alerts(a));
    }
    let _ = writeln!(out, "{ind}timeouts: {timeouts}");
    if let Some(t) = backend_tls(&p.backend_tls) {
        let _ = writeln!(out, "{ind}backend_tls: {t}");
    }
    if let Some(s) = server_socket(&p.server_socket) {
        let _ = writeln!(out, "{ind}server_socket: {s}");
    }
    rule_list(out, ind, "stick", &p.stick);
    persist::redispatch_and_persist(out, ind, p.redispatch, p.persist);
    if p.allbackups {
        let _ = writeln!(out, "{ind}allbackups: true");
    }
    if let Some(s) = persist::state_value(&p.server_state) {
        let _ = writeln!(out, "{ind}server_state: {s}");
    }
    if let Some(n) = p.fullconn {
        let _ = writeln!(out, "{ind}fullconn: {n}");
    }
    if let Some(name) = &p.persist_rdp_cookie {
        let _ = writeln!(out, "{ind}persist_rdp_cookie: {}", quote(name));
    }
    persist::use_server(out, ind, &p.use_server);
    persist::list(out, ind, "force_persist", &p.force_persist);
    let _ = writeln!(out, "{ind}retries: {}", p.retries);
    if p.abort_on_close {
        let _ = writeln!(out, "{ind}abort_on_close: true");
    }
}

/// Полный YAML без шапки. Шапку с предупреждениями добавляет вызывающий код.
pub fn render(built: &Built) -> String {
    let mut out = String::new();
    out.push_str(&listen::listen(&built.http, &built.https, &built.http3));
    acl_block(&mut out, "  ", &built.front.acls);
    rule_list(&mut out, "  ", "tcp_request", &built.front.rules);
    rule_list(&mut out, "  ", "quic_initial", &built.front.quic);
    listen::more(&mut out, &built.more);
    if let Some(t) = listen::tls(built) {
        out.push_str(&t);
    }
    if let Some(a) = listen::acme_sections(built) {
        out.push_str(&a);
    }
    if let Some(l) = limits::limits(built) {
        out.push_str(&l);
    }
    if !built.set_vars.is_empty() {
        limits::set_vars(&mut out, &built.set_vars);
    }
    for (key, args) in [("http_err_codes", &built.http_err), ("http_fail_codes", &built.http_fail)] {
        if !args.is_empty() {
            let _ = writeln!(out, "{key}: {}", quote(&args.join(" ")));
        }
    }
    if let Some(l) = listen::log(&built.log) {
        out.push_str(&l);
    }
    if !built.loggers.is_empty() {
        out.push_str("loggers:\n");
        for (name, targets) in &built.loggers {
            let _ = writeln!(out, "  {}:", quote(name));
            for (text, _) in targets {
                let _ = writeln!(out, "    - {}", quote(text));
            }
        }
    }
    run::run(&mut out, built);
    if let Some(file) = &built.server_state {
        // HAProxy never writes its state file: the operator does, so the output does not save either.
        out.push_str(&format!("server_state:\n  file: {}\n  save: false\n", quote(file)));
    }
    if let Some(file) = &built.stats_file {
        out.push_str(&format!("stats_file: {}\n", quote(file)));
    }
    if built.dns != Dns::default() {
        dns::dns(&mut out, &built.dns);
    }
    if !built.resolvers.is_empty() {
        dns::resolvers(&mut out, &built.resolvers);
    }
    if !built.stick_tables.is_empty() {
        stick::tables(&mut out, &built.stick_tables);
    }
    if !built.bandwidth.is_empty() {
        limits::bandwidth(&mut out, &built.bandwidth);
    }
    if !built.spoe.is_empty() {
        spoe::engines(&mut out, &built.spoe);
    }
    if !built.fastcgi_apps.is_empty() {
        fastcgi_apps(&mut out, &built.fastcgi_apps);
    }
    out.push_str(&crate::rings::render(&built.rings));
    out.push_str(&crate::log_forwards::render(&built.log_forwards));
    let backends = built
        .sites
        .iter()
        .flat_map(|s| s.routes.iter())
        .filter_map(|r| match &r.action {
            Action::Proxy(p) => Some(p.backends.iter()),
            _ => None,
        })
        .flatten()
        .chain(built.tcp.iter().flat_map(|l| l.pools()).flat_map(|p| p.backends.iter()));
    out.push_str(&health::named_checks(backends));
    if !built.peers.is_empty() {
        peers(&mut out, &built.peers);
    }
    if !built.mailers.is_empty() {
        mailers(&mut out, &built.mailers);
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
            tcp(&mut out, l, &built.tls);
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
