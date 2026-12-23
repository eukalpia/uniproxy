//! Compiling the configuration into an [`HttpService`]. Every error in rules, ACLs, tables and
//! pages is collected, so that one run reports them all.

use uniproxy_config::model::{Backend, Proxy, ProxyProtocol, Site};
use uniproxy_core::lb::{Addrs, ServerSpec};
use uniproxy_core::tcp::SendProxy;
use uniproxy_core::upstream::TlsBuilder;
use uniproxy_rules::{Phase, RuleSet};

use super::*;

#[path = "track_links.rs"]
mod track_links;
use track_links::link_tracks;
use crate::errors::ErrorStore;
use crate::site_opts::{SiteExt, UniqueIdRt};

/// The servers that a backend of the configuration stands for.
type Servers<'a> = &'a dyn Fn(&Backend) -> Result<Vec<Addrs>, String>;

/// Rule sets of one route: `http_request`, `http_response`, `http_after_response`.
struct RouteRules {
    req: RuleSet,
    resp: RuleSet,
    after: RuleSet,
}

impl HttpService {
    /// [`HttpService::build_with`] where every backend is one server: `resolve` turns its
    /// address into a socket address.
    pub fn build<A: Into<Addrs>>(
        config: &Config,
        opts: HttpOptions,
        resolve: impl Fn(&Address) -> Result<A, String>,
    ) -> Result<HttpService, String> {
        HttpService::build_with(config, opts, &|b| Ok(vec![resolve(&b.addr)?.into()]))
    }

    /// Compiles `config.sites`. `servers` says which servers a backend stands for: always as
    /// many as its `replicas`.
    pub fn build_with(config: &Config, mut opts: HttpOptions, servers: Servers<'_>) -> Result<HttpService, String> {
        opts.max_head = (config.limits.max_header.0 as usize).max(1024);
        opts.max_body = config.limits.max_body.map(|b| b.0);
        opts.max_connections = config.limits.max_connections;
        opts.max_compressions = config.limits.max_compressions;
        opts.head_timeout = config.limits.header_timeout;
        let router = Router::build(config);
        let routes = routes(&router, &opts, servers)?;
        let route_names: Vec<String> =
            router.route_ids().map(|id| router.site_config(router.site_of(id)).host.clone()).collect();
        let Statistics { registry: stats, ids, backends } = statistics(&routes, &route_names, opts.threads)?;

        let (mut errors, mut warnings) = (Vec::new(), Vec::new());
        let userlists = build_userlists(config, &mut errors, &mut warnings);
        let stick_tables = Arc::new(crate::stick::build_tables(config, opts.threads, &mut errors));
        check_userlist_refs(config, &userlists, &mut errors);
        let mut acls = uniproxy_acl::cond::AclSet::new()
            .with_tables(config.stick_tables.iter().map(|t| t.name.clone()))
            .with_lists(Arc::clone(&opts.lists));
        if let Some(dir) = &opts.config_dir {
            acls = acls.with_base_dir(dir);
        }
        let site_rules: Vec<SiteRules> = config.sites.iter().map(|s| rules_of_site(s, acls.clone(), &mut errors)).collect();
        let route_rules: Vec<RouteRules> =
            router.route_ids().map(|id| rules_of_route(&router, id, &site_rules, &mut errors)).collect();
        let route_pins = router.route_ids().map(|id| pins_of_route(&router, id, &site_rules, &mut errors)).collect();
        let route_sticks = router.route_ids().map(|id| sticks_of_route(&router, id, &routes, &site_rules, &stick_tables, &mut errors)).collect();
        let mut site_ext: Vec<SiteExt> = config.sites.iter().zip(&site_rules).map(|(s, r)| extras_of_site(s, r, &mut errors)).collect();
        for (id, rules) in router.route_ids().zip(&route_rules) {
            let wait = &mut site_ext[router.site_of(id).index()].body_wait;
            *wait = (*wait).max(rules.req.longest_body_wait());
        }
        let site_caches = caches(config, &mut errors);
        let pages = error_pages(config, &opts, &site_rules, &route_rules, &mut errors);
        if !errors.is_empty() {
            return Err(errors.join("\n"));
        }
        let keeps_state = !stick_tables.is_empty()
            || site_rules.iter().flat_map(|s| [&s.req, &s.resp, &s.after]).any(RuleSet::leaves_state)
            || route_rules.iter().flat_map(|r| [&r.req, &r.resp, &r.after]).any(RuleSet::leaves_state);
        let mut route_after = Vec::with_capacity(route_rules.len());
        let mut route_main = Vec::with_capacity(route_rules.len());
        for r in route_rules {
            route_after.push(r.after);
            route_main.push((r.req, r.resp));
        }
        Ok(HttpService {
            route_after,
            errors: pages,
            site_ext,
            site_hosts: config.sites.iter().map(|s| s.host.clone()).collect(),
            stats,
            ids,
            route_names,
            backends,
            live: std::sync::atomic::AtomicUsize::new(0),
            router,
            routes,
            limits: Limits { max_head_bytes: opts.max_head, ..Limits::default() },
            rate_limits: config.sites.iter().map(|s| rate_limit(s, opts.threads)).collect(),
            opts,
            log_format: config.log.format.clone(),
            log_fmt: log_format(&config.log.format, &acls)?,
            separate_errors: config.log.separate_errors,
            epoch: std::time::Instant::now(),
            acme: None,
            trusted_proxies: config.trusted_proxies.clone(),
            https_sites: Vec::new(),
            https_port: None,
            site_rules,
            site_caches,
            client_auth_required: config.sites.iter().map(|s| s.client_auth.as_ref().is_some_and(|c| c.required)).collect(),
            userlists,
            stick_tables,
            keeps_state,
            process_vars: Default::default(),
            warnings,
            route_rules: route_main,
            route_pins,
            route_sticks,
        })
    }
}

fn routes(router: &Router, opts: &HttpOptions, servers: Servers<'_>) -> Result<Vec<RouteRt>, String> {
    let mut tls = TlsBuilder::new(opts.config_dir.clone());
    let mut out = Vec::new();
    // Per proxy route: the index of its first server for each backend, for `track`.
    let mut firsts: Vec<Option<Vec<usize>>> = Vec::new();
    for id in router.route_ids() {
        match &router.route_config(id).action {
            Action::Redirect(r) => {
                out.push(RouteRt::Redirect { to: r.to.clone(), code: r.code });
                firsts.push(None);
            }
            Action::Proxy(p) => {
                let compress = router.site_config(router.site_of(id)).compress.as_ref();
                let (route, first) = proxy_route(p, compress, &mut tls, servers)?;
                out.push(RouteRt::Proxy(Box::new(route)));
                firsts.push(Some(first));
            }
        }
    }
    link_tracks(router, &out, &firsts)?;
    Ok(out)
}

/// The check settings of one backend's servers: its own `check` port and address, and the TLS
/// settings a check needs when the server has none (see `wants_tls` in `uniproxy_core::health`).
fn check_target(p: &Proxy, b: &Backend, tls_builder: &mut TlsBuilder) -> Result<uniproxy_core::health::CheckTarget, String> {
    let (port, addr) = (b.check.as_ref().and_then(|c| c.port), b.check.as_ref().and_then(|c| c.addr));
    let moved = port.or(p.health.port).is_some() || addr.or(p.health.addr).is_some();
    let tls = if !b.tls && uniproxy_core::health::target::wants_tls(p.health.tls, moved, false) {
        tls_builder.server(&Backend { tls: true, ..b.clone() }, &p.backend_tls)?
    } else {
        None
    };
    Ok(uniproxy_core::health::CheckTarget { port, addr, tls })
}

fn send_proxy_of(p: ProxyProtocol) -> SendProxy {
    match p {
        ProxyProtocol::Off => SendProxy::Off,
        ProxyProtocol::V1 => SendProxy::V1,
        ProxyProtocol::V2 => SendProxy::V2,
    }
}

/// A proxy route, and the index of its first server for each backend (a backend with replicas
/// has several).
fn proxy_route(
    p: &Proxy,
    compress: Option<&uniproxy_config::model::Compress>,
    tls_builder: &mut TlsBuilder,
    servers: Servers<'_>,
) -> Result<(ProxyRoute, Vec<usize>), String> {
    let algo = Algo::try_from(&p.balance).map_err(|e| format!("balance {} is not implemented yet for HTTP routes", e.0))?;
    let mut specs = Vec::new();
    let mut first = Vec::new();
    let mut targets = Vec::new();
    for b in &p.backends {
        let tls = tls_builder.server(b, &p.backend_tls)?;
        let start = specs.len();
        first.push(start);
        specs.extend(servers(b)?.into_iter().map(|addrs| ServerSpec {
            weight: b.weight,
            backup: b.backup,
            max_connections: b.max_connections,
            tls: tls.clone(),
            http2: b.http2,
            send_proxy: send_proxy_of(b.send_proxy),
            disabled: b.disabled,
            maxqueue: b.maxqueue,
            cut_when_down: b.shutdown_when_down,
            cut_backups_when_back: b.shutdown_backups_when_up,
            slowstart: b.slowstart,
            minconn: b.minconn,
            // A server without `cookie:` gets an id derived from its name.
            cookie: p.cookie.as_ref().map(|ck| {
                b.cookie.clone().unwrap_or_else(|| {
                    uniproxy_core::cookie::id_of(&addrs.name, ck.dynamic_cookie_key.as_deref().map(str::as_bytes))
                })
            }),
            ..ServerSpec::new(addrs)
        }));
        let target = check_target(p, b, tls_builder)?;
        targets.extend(std::iter::repeat_n(target, specs.len() - start));
    }
    let route = ProxyRoute {
        pool: Pool::with_options(
            specs,
            algo,
            uniproxy_core::lb::PoolOptions { allbackups: p.allbackups, fullconn: p.fullconn, hash: hash_options(&p.hash) },
        ),
        queue: p.timeouts.queue,
        hash_by: HashKey::of(&p.balance, &p.hash),
        compress: compress.map(|c| Arc::new(policy_of(c))),
        connect: p.timeouts.connect,
        request: p.timeouts.request,
        idle: p.timeouts.idle,
        tunnel: p.timeouts.tunnel.unwrap_or(p.timeouts.idle),
        health: p.health.enabled.then(|| CheckParams { targets: targets.into(), ..CheckParams::from(&p.health) }),
        retries: p.retries,
        cookie: p.cookie.as_ref().map(|ck| Arc::new(crate::persist::CookieRt::new(ck))),
        retry_on: p.retry_on.clone(),
        redispatch: p.redispatch,
        persist: p.persist,
        prefer_last_server: p.prefer_last_server,
        pool_max_conn: p.pool_max_conn,
        pool_purge_delay: p.pool_purge_delay,
    };
    Ok((route, first))
}

fn hash_options(h: &uniproxy_config::model::HashConfig) -> uniproxy_core::lb::HashOptions {
    use uniproxy_config::model::HashMethod as Config;
    use uniproxy_core::lb::HashMethod;
    let method = match h.method {
        Config::Rendezvous => HashMethod::Rendezvous,
        Config::MapBased => HashMethod::MapBased,
        Config::Consistent => HashMethod::Consistent,
    };
    uniproxy_core::lb::HashOptions { method, balance_factor: h.balance_factor }
}

/// The counters: frontends are the listeners, backends the routes (`<host>#<n>`).
struct Statistics {
    registry: Arc<uniproxy_stats::Registry>,
    ids: StatIds,
    /// The routes to servers.
    backends: Vec<overview::Backend>,
}

fn statistics(routes: &[RouteRt], hosts: &[String], threads: usize) -> Result<Statistics, String> {
    let mut registry = uniproxy_stats::RegistryBuilder::new();
    let (http, https) = (registry.frontend("http"), registry.frontend("https"));
    let mut ids = StatIds { http, https, backends: Vec::new(), servers: Vec::new() };
    let mut backends = Vec::new();
    let mut of_host = std::collections::HashMap::<&str, usize>::new();
    for (route, host) in routes.iter().zip(hosts) {
        let n = of_host.entry(host).or_insert(0);
        let name = format!("{host}#{n}");
        *n += 1;
        let id = registry.backend(&name);
        let mut servers = Vec::new();
        if let RouteRt::Proxy(p) = route {
            let all = p.pool.servers().iter().enumerate();
            servers.extend(all.map(|(k, s)| registry.server(id, overview::server_name(s, k), s.backup)));
            let check = p.health.as_ref().map(|h| overview::CheckLayer::of(&h.probe));
            backends.push(overview::Backend { id, name, pool: p.pool.clone(), servers: servers.clone(), check });
        }
        ids.backends.push(id);
        ids.servers.push(servers);
    }
    let registry = Arc::new(registry.build(threads.max(1)).map_err(|e| format!("stats: {e}"))?);
    Ok(Statistics { registry, ids, backends })
}

fn rate_limit(site: &Site, threads: usize) -> Option<SiteLimit> {
    let rl = site.rate_limit.as_ref()?;
    Some(SiteLimit { limiter: RateLimiter::from_config(rl, threads.max(1)), key: rl.key.clone() })
}

/// The site's ACLs and rules.
fn rules_of_site(site: &Site, mut acls: uniproxy_acl::cond::AclSet, errors: &mut Vec<String>) -> SiteRules {
    for a in &site.acls {
        if let Err(e) = acls.add_line(&format!("acl {} {}", a.name, a.body.text)) {
            errors.push(format!("{}:{}: acl {}: {}", a.body.file, a.body.line, a.name, e.message));
        }
    }
    let sets = [&site.http_request, &site.http_response, &site.http_after_response];
    let RouteRules { req, resp, after } = rule_sets(sets, &acls, site.tarpit, site, errors);
    SiteRules { acls, req, resp, after }
}

fn rules_of_route(router: &Router, id: uniproxy_route::RouteId, site_rules: &[SiteRules], errors: &mut Vec<String>) -> RouteRules {
    let (route, site) = (router.route_config(id), router.site_of(id));
    let sets = [&route.http_request, &route.http_response, &route.http_after_response];
    rule_sets(sets, &site_rules[site.index()].acls, route_tarpit(route), router.site_config(site), errors)
}

/// Compiles request, response and after-response rules; `capture ... id` must name a slot that
/// `captures` of the site declares.
fn rule_sets(
    [req, resp, after]: [&Vec<uniproxy_config::model::RuleText>; 3],
    acls: &uniproxy_acl::cond::AclSet,
    tarpit: Duration,
    site: &Site,
    errors: &mut Vec<String>,
) -> RouteRules {
    let mut compile = |texts, phase, slots: &[uniproxy_config::model::CaptureSpec]| {
        let set = compile_rules(texts, acls, phase, tarpit, errors).with_capture_lens(&slot_lens(slots));
        check_capture_ids(&site.host, &set, slots, errors);
        set
    };
    RouteRules {
        req: compile(req, Phase::Request, &site.captures.request),
        resp: compile(resp, Phase::Response, &site.captures.response),
        after: compile(after, Phase::AfterResponse, &site.captures.response),
    }
}

/// `use_server`, `force_persist` and `ignore_persist` of a route.
fn pins_of_route(router: &Router, id: uniproxy_route::RouteId, site_rules: &[SiteRules], errors: &mut Vec<String>) -> RoutePins {
    let mut pins = RoutePins::default();
    let Action::Proxy(p) = &router.route_config(id).action else { return pins };
    let acls = &site_rules[router.site_of(id).index()].acls;
    for u in &p.use_server {
        let Some(at) = p.backends.iter().position(|b| b.name.as_deref() == Some(u.server.as_str())) else {
            errors.push(format!("use_server: нет бэкенда \"{}\"", u.server));
            continue;
        };
        if let Some(cond) = compile_condition(u.cond.as_deref(), acls, errors) {
            // A backend before it may be several servers.
            let idx = p.backends[..at].iter().map(|b| b.replicas.count()).sum();
            pins.use_server.push((idx, cond));
        }
    }
    let mut conditions = |texts: &[String]| texts.iter().filter_map(|t| compile_condition(Some(t), acls, errors).flatten()).collect();
    pins.force_persist = conditions(&p.force_persist);
    pins.ignore_persist = conditions(&p.ignore_persist);
    pins
}

/// The `stick:` rules of a route, against the tables of the configuration.
fn sticks_of_route(
    router: &Router,
    id: uniproxy_route::RouteId,
    routes: &[RouteRt],
    site_rules: &[SiteRules],
    tables: &crate::stick::Tables,
    errors: &mut Vec<String>,
) -> Option<Box<crate::stick::RouteSticks>> {
    let Action::Proxy(p) = &router.route_config(id).action else { return None };
    let acls = &site_rules[router.site_of(id).index()].acls;
    let servers = match &routes[id.index()] {
        RouteRt::Proxy(r) => r.pool.servers().to_vec(),
        RouteRt::Redirect { .. } => Vec::new(),
    };
    crate::stick::compile_sticks(&p.stick, acls, tables, &servers, errors)
}

fn extras_of_site(site: &Site, rules: &SiteRules, errors: &mut Vec<String>) -> SiteExt {
    let unique_id = site.unique_id.as_ref().and_then(|u| match uniproxy_rules::LogFmt::compile(&u.format, &rules.acls, false) {
        Ok(fmt) => Some(UniqueIdRt { fmt, header: u.header.clone() }),
        Err(e) => {
            errors.push(format!("site {}: unique_id format: {e}", site.host));
            None
        }
    });
    SiteExt {
        options: site.options.clone(),
        unique_id,
        captures: site.captures.clone(),
        rules_see_body: crate::site_opts::rules_see_body(site),
        body_wait: rules.req.longest_body_wait(),
        normalizes_uri: rules.req.normalizes_uri(),
    }
}

fn caches(config: &Config, errors: &mut Vec<String>) -> Vec<Option<uniproxy_cache::CacheConfig>> {
    let site_caches: Vec<Option<uniproxy_cache::CacheConfig>> = config
        .sites
        .iter()
        .map(|site| {
            site.cache.as_ref().map(|c| uniproxy_cache::CacheConfig {
                total_max_size: c.size.0 as usize,
                max_object_size: c.max_object.0 as usize,
                max_age: c.max_age.as_secs().max(1),
                process_vary: c.vary,
                ..uniproxy_cache::CacheConfig::new(c.size.0 as usize)
            })
        })
        .collect();
    for (site, c) in config.sites.iter().zip(&site_caches) {
        if let Some(c) = c
            && let Err(e) = c.validate()
        {
            errors.push(format!("site {}: cache: {e}", site.host));
        }
    }
    site_caches
}

/// The error pages of the sites, and the files that rules (`deny ... errorfile`) name.
fn error_pages(config: &Config, opts: &HttpOptions, sites: &[SiteRules], routes: &[RouteRules], errors: &mut Vec<String>) -> ErrorStore {
    let of_sites = sites.iter().flat_map(|s| [&s.req, &s.resp]);
    let of_routes = routes.iter().flat_map(|r| [&r.req, &r.resp]);
    let named: Vec<_> = of_sites.chain(of_routes).flat_map(RuleSet::error_pages).collect();
    ErrorStore::build(config, opts.config_dir.as_deref(), &named).unwrap_or_else(|es| {
        errors.extend(es);
        ErrorStore::default()
    })
}

/// The compiled access-log format, when it is a HAProxy one.
fn log_format(format: &LogFormat, acls: &uniproxy_acl::cond::AclSet) -> Result<Option<uniproxy_rules::LogFmt>, String> {
    use uniproxy_rules::logfmt::builtin;
    let LogFormat::Haproxy(text) = format else { return Ok(None) };
    let text = match text.as_str() {
        "httplog" => builtin::HTTPLOG,
        "clf" => builtin::HTTPLOG_CLF,
        "httpslog" => builtin::HTTPSLOG,
        "tcplog" => builtin::TCPLOG,
        custom => custom,
    };
    uniproxy_rules::LogFmt::compile_log(text, acls).map(Some).map_err(|e| format!("log.format: {e}"))
}

/// Compiles an `if ...` / `unless ...` condition against the site's ACLs. `Ok(None)` for no
/// condition; `None` with an error recorded when the condition does not parse.
fn compile_condition(
    text: Option<&str>,
    acls: &uniproxy_acl::cond::AclSet,
    errors: &mut Vec<String>,
) -> Option<Option<uniproxy_acl::cond::Condition>> {
    match text {
        None => Some(None),
        Some(t) => match acls.condition(t) {
            Ok(c) => Some(Some(c)),
            Err(e) => {
                errors.push(format!("условие \"{t}\": {}", e.message));
                None
            }
        },
    }
}

fn compile_rules(
    texts: &[uniproxy_config::model::RuleText],
    acls: &uniproxy_acl::cond::AclSet,
    phase: uniproxy_rules::Phase,
    tarpit: Duration,
    errors: &mut Vec<String>,
) -> uniproxy_rules::RuleSet {
    let lines: Vec<(&str, uniproxy_rules::Pos)> = texts
        .iter()
        .map(|t| (t.text.as_str(), uniproxy_rules::Pos { file: t.file.clone(), line: t.line as u32 }))
        .collect();
    match uniproxy_rules::RuleSet::parse(&lines, acls, phase) {
        Ok(r) => r.with_tarpit_delay(tarpit),
        Err(es) => {
            errors.extend(es.iter().map(|e| format!("{}: {}", e.pos, e.message)));
            uniproxy_rules::RuleSet::parse(&[], acls, phase).expect("empty rule set")
        }
    }
}

/// Rule sets of a route with the route's own `timeout tarpit`.
fn route_tarpit(route: &uniproxy_config::model::Route) -> Duration {
    match &route.action {
        uniproxy_config::model::Action::Proxy(p) => p.timeouts.tarpit,
        _ => uniproxy_config::model::Timeouts::DEFAULT_TARPIT,
    }
}

/// The length of each capture slot, by slot number.
fn slot_lens(specs: &[uniproxy_config::model::CaptureSpec]) -> Vec<usize> {
    specs.iter().map(|s| s.len).collect()
}

/// Every `capture ... id <n>` of `set` names a declared slot in `specs`.
fn check_capture_ids(
    host: &str,
    set: &uniproxy_rules::RuleSet,
    specs: &[uniproxy_config::model::CaptureSpec],
    errors: &mut Vec<String>,
) {
    for id in set.capture_ids() {
        if !matches!(specs.get(id), Some(spec) if spec.header.is_none()) {
            errors.push(format!(
                "site {host}: capture id {id} is not a declared capture slot (add `len` without `header` to captures)"
            ));
        }
    }
}

/// Userlists from the config, through the HAProxy userlist syntax of `uniproxy-auth`.
fn build_userlists(
    config: &uniproxy_config::Config,
    errors: &mut Vec<String>,
    warnings: &mut Vec<String>,
) -> std::collections::HashMap<String, Arc<uniproxy_auth::Userlist>> {
    use uniproxy_config::model::UserPassword;
    let mut out = std::collections::HashMap::new();
    for list in &config.userlists {
        let mut groups: Vec<&str> = list.users.iter().flat_map(|u| u.groups.iter().map(String::as_str)).collect();
        groups.sort_unstable();
        groups.dedup();
        let mut lines: Vec<String> = groups.iter().map(|g| format!("group {g}")).collect();
        let first_user = lines.len();
        for u in &list.users {
            let (kw, pw) = match &u.password {
                UserPassword::Hash(h) => ("password", h),
                UserPassword::Insecure(p) => ("insecure-password", p),
            };
            if pw.bytes().any(|b| b.is_ascii_whitespace() || b == b'#' || b == b'\\') {
                errors.push(format!("{}:{}: userlist {}: password of {} contains whitespace, # or \\", u.file, u.line, list.name, u.name));
                continue;
            }
            let mut l = format!("user {} {kw} {pw}", u.name);
            if !u.groups.is_empty() {
                l.push_str(&format!(" groups {}", u.groups.join(",")));
            }
            lines.push(l);
        }
        match uniproxy_auth::Userlist::parse(lines.iter().map(String::as_str)) {
            Ok(ul) => {
                for wmsg in ul.warnings() {
                    warnings.push(format!("userlist {}: {wmsg}", list.name));
                }
                out.insert(list.name.clone(), Arc::new(ul));
            }
            Err(e) => {
                let at = e
                    .line()
                    .and_then(|n| n.checked_sub(1 + first_user))
                    .and_then(|i| list.users.get(i))
                    .map_or_else(|| format!("userlist {}", list.name), |u| format!("{}:{}: userlist {}", u.file, u.line, list.name));
                errors.push(format!("{at}: {}", e.message()));
            }
        }
    }
    out
}

/// `http_auth(<name>)` / `http_auth_group(<name>)` must name a declared userlist: a typo would
/// otherwise deny everyone silently.
fn check_userlist_refs(
    config: &uniproxy_config::Config,
    lists: &std::collections::HashMap<String, Arc<uniproxy_auth::Userlist>>,
    errors: &mut Vec<String>,
) {
    let mut check = |text: &str, file: &str, line: usize| {
        let mut rest = text;
        while let Some(i) = rest.find("http_auth") {
            rest = &rest[i + "http_auth".len()..];
            let after = rest.strip_prefix("_group").unwrap_or(rest);
            if let Some(args) = after.strip_prefix('(')
                && let Some(end) = args.find(')')
            {
                let name = args[..end].trim();
                if !lists.contains_key(name) {
                    errors.push(format!("{file}:{line}: no userlist named \"{name}\""));
                }
            }
        }
    };
    for site in &config.sites {
        for a in &site.acls {
            check(&a.body.text, &a.body.file, a.body.line);
        }
        let route_rules = site.routes.iter().flat_map(|r| r.http_request.iter().chain(&r.http_response));
        for r in site.http_request.iter().chain(&site.http_response).chain(route_rules) {
            check(&r.text, &r.file, r.line);
        }
    }
}

fn policy_of(c: &uniproxy_config::model::Compress) -> uniproxy_compress::Policy {
    use uniproxy_compress::Algo;
    use uniproxy_config::model::CompressAlgo;
    uniproxy_compress::Policy {
        algorithms: c
            .algorithms
            .iter()
            .map(|a| match a {
                CompressAlgo::Brotli => Algo::Brotli,
                CompressAlgo::Gzip => Algo::Gzip,
                CompressAlgo::Deflate => Algo::Deflate,
            })
            .collect(),
        content_types: c.types.clone(),
        min_size: c.min_size.0,
        level: c.level,
        ..uniproxy_compress::Policy::default()
    }
}
