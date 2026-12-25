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
mod stick;

use self::backend::{backend_tls, backends};
use self::server_socket::server_socket;
use self::rules::{acl_block, headers, rule_list};
use crate::routes::Built;
use crate::time::format_ms;
use std::fmt::Write;
use uniproxy_config::model::{
    Action, Address, Balance, Compress, CompressAlgo, Dns, EmailAlerts, FastcgiAppDef, FastcgiSource, FastcgiUse,
    HashConfig, HashFunction, HashMethod, MailersDef, PathMatch, Route, Site, SiteCache,
    SyslogLevel, TcpListener, TcpTimeouts, Timeouts, TlsMode, TlsPolicy, UserPassword, UserlistDef, ValueMatch,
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
            // YAML reads these as line breaks too.
            '\u{2028}' | '\u{2029}' => {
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
    let factor = h.balance_factor.map_or(String::new(), |f| format!(", balance_factor: {f}"));
    format!("{{method: {method}, function: {function}, avalanche: {}{factor}}}", h.avalanche)
}

fn balance(b: &Balance) -> String {
    match b {
        Balance::RoundRobin => "round-robin".into(),
        Balance::LeastConn => "least-conn".into(),
        Balance::Random => "random".into(),
        Balance::Source => "source".into(),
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
    out.push('}');
    out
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
        if !a.app.acls.is_empty() {
            let _ = writeln!(out, "    acls:");
            for acl in &a.app.acls {
                let _ = writeln!(out, "      {}: {}", quote(&acl.name), quote(&acl.body.text));
            }
        }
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
    match cond.as_deref().and_then(|c| c.split_once(' ')) {
        None => String::new(),
        Some((how, what)) => format!(", {how}: {}", quote(what)),
    }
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
    ident_lines(out, "    ", &l.ident);
    let _ = writeln!(out, "    to: {}", backends(&l.backends));
    let _ = writeln!(out, "    balance: {}", quote(&balance(&l.balance)));
    let _ = writeln!(out, "    health: {}", health::health(&l.health, true));
    if let Some(a) = &l.alerts {
        let _ = writeln!(out, "    alerts: {}", alerts(a));
    }
    if let Some(t) = &l.tls {
        let _ = writeln!(out, "    tls: {}", listen::tcp_tls(t, top));
    }
    let t: &TcpTimeouts = &l.timeouts;
    let _ = writeln!(
        out,
        "    timeouts: {{connect: {}, idle: {}, queue: {}{}}}",
        quote(&format_ms(t.connect.as_millis() as u64)),
        quote(&format_ms(t.idle.as_millis() as u64)),
        quote(&format_ms(t.queue.as_millis() as u64)),
        set_timeouts(&[("client", t.client), ("client_fin", t.client_fin), ("server_fin", t.server_fin)])
    );
    if let Some(t) = backend_tls(&l.backend_tls) {
        let _ = writeln!(out, "    backend_tls: {t}");
    }
    if let Some(s) = server_socket(&l.server_socket) {
        let _ = writeln!(out, "    server_socket: {s}");
    }
    acl_block(out, "    ", &l.acls);
    rule_list(out, "    ", "tcp_request", &l.tcp_request);
    let _ = writeln!(out, "    accept_proxy: {}", l.accept_proxy.is_on());
    let _ = writeln!(out, "    max_connections: {}", l.max_connections);
    if let Some(n) = l.max_connections_per_second {
        let _ = writeln!(out, "    max_connections_per_second: {n}");
    }
    let _ = writeln!(out, "    retries: {}", l.retries);
    if l.abort_on_close {
        let _ = writeln!(out, "    abort_on_close: true");
    }
    if let Some(sl) = &l.log {
        let _ = writeln!(out, "    log: {}", listen::site_log(sl));
    }
    let logging = [("log: false", !l.logging.on && l.log.is_none()), ("dontlog_normal: true", l.logging.dontlog_normal), ("dontlog_null: true", l.logging.dontlog_null)];
    for (line, _) in logging.iter().filter(|(_, set)| *set) {
        let _ = writeln!(out, "    {line}");
    }
}

/// Полный YAML без шапки. Шапку с предупреждениями добавляет вызывающий код.
pub fn render(built: &Built) -> String {
    let mut out = String::new();
    out.push_str(&listen::listen(&built.http, &built.https, &built.http_opts, &built.https_opts, &built.http3));
    acl_block(&mut out, "  ", &built.front.acls);
    rule_list(&mut out, "  ", "tcp_request", &built.front.rules);
    rule_list(&mut out, "  ", "quic_initial", &built.front.quic);
    if let Some(t) = listen::tls(&built.tls, &built.tls_certs, &built.tls_crt_lists, &built.sni, &built.acme) {
        out.push_str(&t);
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
    run::run(&mut out, built);
    if let Some(file) = &built.server_state {
        // HAProxy never writes its state file: the operator does, so the output does not save either.
        out.push_str(&format!("server_state:\n  file: {}\n  save: false\n", quote(file)));
    }
    if built.dns != Dns::default() {
        dns::dns(&mut out, &built.dns);
    }
    if !built.stick_tables.is_empty() {
        stick::tables(&mut out, &built.stick_tables);
    }
    if !built.bandwidth.is_empty() {
        limits::bandwidth(&mut out, &built.bandwidth);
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
        .chain(built.tcp.iter().flat_map(|l| l.backends.iter()));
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
