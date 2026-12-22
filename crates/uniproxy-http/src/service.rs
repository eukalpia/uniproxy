//! Configuration of the HTTP proxy: routes compiled to server pools, shared by threads.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use uniproxy_config::Config;
use uniproxy_config::model::{Action, Address, LogFormat, RateKey};
use uniproxy_core::health::CheckParams;
use uniproxy_core::lb::{Algo, Picker, Pool};
use uniproxy_h1::Limits;
use uniproxy_route::Router;

use uniproxy_stick::{RateLimiter, StickKey};

use crate::pool::IdlePool;

/// Global HTTP timeouts and limits.
#[derive(Debug, Clone)]
pub struct HttpOptions {
    /// Time to receive a complete request head (HAProxy `timeout http-request`).
    pub head_timeout: Duration,
    /// Idle time allowed between requests on a kept-alive client connection
    /// (HAProxy `timeout http-keep-alive`).
    pub keepalive_timeout: Duration,
    /// Longest time a client may take to accept what we send outside a route's exchange (where
    /// the route's `timeouts.idle` counts): the proxy's own replies, HTTP/2 output.
    pub write_timeout: Duration,
    /// Largest request head.
    pub max_head: usize,
    /// Largest request body; `None` = unlimited.
    pub max_body: Option<u64>,
    /// Largest response head from a server.
    pub max_response_head: usize,
    /// Idle connections kept per server per thread. Generous on purpose: when it is below
    /// the real concurrency, every extra request opens and closes a server connection
    /// (measured: HTTP/2 with 1280 concurrent streams fell from 350k to 8k req/s at 64).
    /// Idle ones still expire after 30 s.
    pub max_idle_per_server: usize,
    /// Whether this listener terminates TLS (sets `X-Forwarded-Proto`).
    pub tls: bool,
    /// Event-loop threads (sizes the rate-limit tables, splits `max_connections`).
    pub threads: usize,
    /// Directory of the config file: relative `-f` pattern files and `file` replies resolve
    /// against it.
    pub config_dir: Option<std::path::PathBuf>,
    /// Responses compressed at once in the process (`limits.max_compressions`).
    pub max_compressions: u32,
    /// Client connections per process (HTTP and HTTPS together, split evenly over threads).
    /// Beyond it new connections are accepted and closed at once, so descriptors and memory
    /// stay bounded under a flood.
    pub max_connections: u32,
}

impl Default for HttpOptions {
    fn default() -> Self {
        HttpOptions {
            head_timeout: Duration::from_secs(10),
            keepalive_timeout: Duration::from_secs(60),
            write_timeout: Duration::from_secs(60),
            max_head: 16 * 1024,
            max_body: None,
            max_response_head: 64 * 1024,
            max_idle_per_server: 4096,
            tls: false,
            threads: 1,
            max_connections: 100_000,
            config_dir: None,
            max_compressions: 256,
        }
    }
}

/// What a route does with its requests.
pub(crate) enum RouteRt {
    Proxy(Box<ProxyRoute>),
    Redirect { to: String, code: u16 },
}

/// A route to servers: its pool and how requests are sent there.
pub(crate) struct ProxyRoute {
    pub(crate) pool: Arc<Pool>,
    pub(crate) connect: Duration,
    pub(crate) request: Duration,
    pub(crate) idle: Duration,
    /// Silence allowed after a protocol switch (WebSocket).
    pub(crate) tunnel: Duration,
    /// How long a request waits for a free server when all are at `max_connections`.
    pub(crate) queue: Duration,
    /// The site's compression policy, when it compresses.
    pub(crate) compress: Option<Arc<uniproxy_compress::Policy>>,
    /// What `balance: uri` / `header:<name>` hashes.
    pub(crate) hash_by: Option<HashBy>,
    pub(crate) health: Option<CheckParams>,
    /// Connect retries to other servers after a refused connection (HAProxy `retries`).
    pub(crate) retries: u32,
    /// Cookie persistence (HAProxy `cookie`), when the route has it.
    pub(crate) cookie: Option<Arc<crate::persist::CookieRt>>,
    /// Which failures are retried (HAProxy `retry-on`).
    pub(crate) retry_on: uniproxy_config::model::RetryOn,
    /// `option redispatch`: `None` pins a cookie to its server; `Some` lets a retry leave it.
    pub(crate) redispatch: Option<i32>,
    /// `option persist`: a cookie's server gets the request even when it is down.
    pub(crate) persist: bool,
    /// `prefer_last_server`: a client connection goes back to the server it used last.
    pub(crate) prefer_last_server: bool,
    /// `pool_max_conn`: idle connections kept per server (`None`: this thread's default).
    pub(crate) pool_max_conn: Option<u32>,
    /// `pool_purge_delay`: how long an idle connection may wait (`None`: the default).
    pub(crate) pool_purge_delay: Option<Duration>,
}

/// A route's compiled `use_server`, `force_persist` and `ignore_persist` rules. `None` as a
/// condition means unconditional.
#[derive(Default)]
pub(crate) struct RoutePins {
    /// (index of the server in the pool, condition), in config order.
    pub(crate) use_server: Vec<(usize, Option<uniproxy_acl::cond::Condition>)>,
    pub(crate) force_persist: Vec<uniproxy_acl::cond::Condition>,
    pub(crate) ignore_persist: Vec<uniproxy_acl::cond::Condition>,
}

/// Everything immutable the HTTP proxy needs; built once per config, shared by threads.
/// Compiled ACLs and rule lists of one site.
pub(crate) struct SiteRules {
    pub acls: uniproxy_acl::cond::AclSet,
    pub req: uniproxy_rules::RuleSet,
    pub resp: uniproxy_rules::RuleSet,
    /// `http-after-response`: after `resp`, on every response (the proxy's own too).
    pub after: uniproxy_rules::RuleSet,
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

/// The request part a hash balance uses.
pub(crate) enum HashBy {
    /// The path (`balance uri`, with its `len`, `depth`, `whole`, `path-only` options).
    Uri(uniproxy_config::model::UriOpts),
    /// The first value of this header, lowercase name (HAProxy `balance hdr(<name>)`).
    Header(String),
    /// The domain of the header's value (`hdr(<name>) use_domain_only`).
    HeaderDomain(String),
    /// The value of a query parameter (`url_param:<name>`).
    UrlParam(String),
}

impl HashBy {
    /// The key for a request; `None` (header or parameter absent) falls back to round-robin.
    pub(crate) fn key(&self, target: &[u8], headers: &[uniproxy_h1::Header<'_>]) -> Option<u64> {
        use uniproxy_core::hashing::{HashFunc, gen_hash, hdr_key, uri_key, url_param_key};
        let header = |name: &str| headers.iter().find(|h| h.name.eq_ignore_ascii_case(name.as_bytes())).map(|h| h.value);
        let bytes: &[u8] = match self {
            HashBy::Uri(o) => uri_key(target, o.whole, o.len, o.depth, o.path_only),
            HashBy::Header(name) => header(name)?,
            HashBy::HeaderDomain(name) => hdr_key(header(name)?, true)?,
            HashBy::UrlParam(name) => url_param_key(query_of(target), name.as_bytes())?,
        };
        // Deterministic (not keyed): every proxy of a cluster sends a URI to the same server.
        Some(u64::from(gen_hash(HashFunc::Wt6, true, bytes)))
    }
}

/// The query string of a request target (after the first `?`), empty when there is none.
fn query_of(target: &[u8]) -> &[u8] {
    target.iter().position(|&b| b == b'?').map_or(&b""[..], |i| &target[i + 1..])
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

pub(crate) struct SiteLimit {
    pub limiter: RateLimiter<StickKey>,
    pub key: RateKey,
}

/// Stats ids, decided at config load.
pub(crate) struct StatIds {
    pub http: uniproxy_stats::FrontendId,
    pub https: uniproxy_stats::FrontendId,
    /// Per route (by `RouteId::index`); redirects get a backend too (for counts).
    pub backends: Vec<uniproxy_stats::BackendId>,
    /// Per route, per pool server index.
    pub servers: Vec<Vec<uniproxy_stats::ServerId>>,
}

pub struct HttpService {
    pub(crate) stats: Arc<uniproxy_stats::Registry>,
    pub(crate) ids: StatIds,
    pub(crate) router: Router,
    pub(crate) routes: Vec<RouteRt>,
    /// Per route: its statistics/API backend name (`<host>#<n>`).
    pub(crate) backend_names: Vec<String>,
    /// Client connections open on this service (all threads): the `limits.max_connections` gauge.
    pub(crate) live: std::sync::atomic::AtomicUsize,
    /// When the service was built (uptime for `show info`).
    pub(crate) started: std::time::Instant,
    /// Bearer token that lifts the runtime API to admin level; `None`: read-only.
    pub(crate) api_token: Option<String>,
    pub(crate) opts: HttpOptions,
    pub(crate) limits: Limits,
    /// Per site (by `SiteId::index`).
    pub(crate) rate_limits: Vec<Option<SiteLimit>>,
    pub(crate) log_format: LogFormat,
    /// Compiled `log.format` when it is a HAProxy log-format.
    pub(crate) log_fmt: Option<uniproxy_rules::LogFmt>,
    /// Log name per route: `host` or `host/path-prefix`.
    pub(crate) route_names: Vec<String>,
    /// Host per site (by `SiteId::index`).
    pub(crate) site_hosts: Vec<String>,
    /// Proxies before us whose word about the client counts.
    pub(crate) trusted_proxies: Vec<uniproxy_config::model::IpNet>,
    /// Origin of the millisecond clock the rate limiters use.
    pub(crate) epoch: std::time::Instant,
    /// Pending ACME HTTP-01 challenges, served at `/.well-known/acme-challenge/<token>`.
    pub(crate) acme: Option<uniproxy_acme::ChallengeStore>,
    /// Per site: does it have HTTPS (for the HTTP→HTTPS redirect)?
    pub(crate) https_sites: Vec<bool>,
    /// The HTTPS listener's port, when there is one.
    pub(crate) https_port: Option<u16>,
    /// Per site: ACLs and `http_request` / `http_response` rules.
    pub(crate) site_rules: Vec<SiteRules>,
    /// Per site: a verified client certificate is required (`client_auth.verify: required`).
    pub(crate) client_auth_required: Vec<bool>,
    /// Per site: response cache settings (each thread builds its own cache from them).
    pub(crate) site_caches: Vec<Option<uniproxy_cache::CacheConfig>>,
    /// Stick tables by name, shared by all threads.
    pub(crate) stick_tables: Arc<crate::stick::Tables>,
    /// Userlists by name (`http_auth(<name>)`).
    pub(crate) userlists: std::collections::HashMap<String, Arc<uniproxy_auth::Userlist>>,
    /// Non-fatal findings while building (plaintext passwords, ...), for the operator.
    pub warnings: Vec<String>,
    /// Per route: (`http_request`, `http_response`) rules.
    pub(crate) route_rules: Vec<(uniproxy_rules::RuleSet, uniproxy_rules::RuleSet)>,
    /// Per route: `use_server`, `force_persist` and `ignore_persist` (see `RoutePins`).
    pub(crate) route_pins: Vec<RoutePins>,
    /// The error pages the proxy generates itself (per site, over the built-ins).
    pub(crate) errors: crate::errors::ErrorStore,
    /// Per site: options, unique id and captures.
    pub(crate) site_ext: Vec<crate::site_opts::SiteExt>,
    /// Per route: `http-after-response` rules.
    pub(crate) route_after: Vec<uniproxy_rules::RuleSet>,
}

impl HttpService {
    /// Compiles `config.sites`. `resolve` turns backend addresses into socket addresses
    /// (DNS at startup in the binary, identity in tests).
    pub fn build(
        config: &Config,
        mut opts: HttpOptions,
        resolve: impl Fn(&Address) -> Result<SocketAddr, String>,
    ) -> Result<HttpService, String> {
        let router = Router::build(config);
        let mut tls_builder = uniproxy_core::upstream::TlsBuilder::new(opts.config_dir.clone());
        let mut routes = Vec::with_capacity(router.route_count());
        for id in router.route_ids() {
            let route = router.route_config(id);
            routes.push(match &route.action {
                Action::Redirect(r) => RouteRt::Redirect { to: r.to.clone(), code: r.code },
                Action::Proxy(p) => {
                    let algo = Algo::try_from(&p.balance).map_err(|e| {
                        format!("balance {} is not implemented yet for HTTP routes", e.0)
                    })?;
                    let servers = p
                        .backends
                        .iter()
                        .map(|b| {
                            let addr = resolve(&b.addr)?;
                            Ok(uniproxy_core::lb::ServerSpec {
                                addr,
                                weight: b.weight,
                                backup: b.backup,
                                max_connections: b.max_connections,
                                tls: tls_builder.server(b, &p.backend_tls, addr)?,
                                slowstart: b.slowstart,
                                // A server without `cookie:` gets an id derived from its address.
                                minconn: b.minconn,
                                cookie: p.cookie.as_ref().map(|ck| {
                                    b.cookie.clone().unwrap_or_else(|| {
                                        uniproxy_core::cookie::default_id(addr, ck.dynamic_cookie_key.as_deref().map(str::as_bytes))
                                    })
                                }),
                            })
                        })
                        .collect::<Result<Vec<_>, String>>()?;
                    RouteRt::Proxy(Box::new(ProxyRoute {
                        pool: Pool::with_options(
                            servers,
                            algo,
                            uniproxy_core::lb::PoolOptions { allbackups: p.allbackups, fullconn: p.fullconn },
                        ),
                        queue: p.timeouts.queue,
                        hash_by: match &p.balance {
                            uniproxy_config::model::Balance::Uri(o) => Some(HashBy::Uri(o.clone())),
                            uniproxy_config::model::Balance::Header(h) => Some(HashBy::Header(h.to_ascii_lowercase())),
                            uniproxy_config::model::Balance::HeaderDomain(h) => Some(HashBy::HeaderDomain(h.to_ascii_lowercase())),
                            uniproxy_config::model::Balance::UrlParam(p) => Some(HashBy::UrlParam(p.clone())),
                            _ => None,
                        },
                        compress: router.site_config(router.site_of(id)).compress.as_ref().map(|c| Arc::new(policy_of(c))),
                        connect: p.timeouts.connect,
                        request: p.timeouts.request,
                        idle: p.timeouts.idle,
                        tunnel: p.timeouts.tunnel.unwrap_or(p.timeouts.idle),
                        health: p.health.enabled.then(|| CheckParams::from(&p.health)),
                        retries: p.retries,
                        cookie: p.cookie.as_ref().map(|ck| Arc::new(crate::persist::CookieRt::new(ck))),
                        retry_on: p.retry_on.clone(),
                        redispatch: p.redispatch,
                        persist: p.persist,
                        prefer_last_server: p.prefer_last_server,
                        pool_max_conn: p.pool_max_conn,
                        pool_purge_delay: p.pool_purge_delay,
                    }))
                }
            });
        }
        opts.max_head = (config.limits.max_header.0 as usize).max(1024);
        opts.max_body = config.limits.max_body.map(|b| b.0);
        opts.max_connections = config.limits.max_connections;
        opts.max_compressions = config.limits.max_compressions;
        let limits = Limits { max_head_bytes: opts.max_head, ..Limits::default() };
        let rate_limits = config
            .sites
            .iter()
            .map(|site| {
                site.rate_limit.as_ref().map(|rl| SiteLimit {
                    limiter: RateLimiter::from_config(rl, opts.threads.max(1)),
                    key: rl.key.clone(),
                })
            })
            .collect();
        let route_names: Vec<String> =
            router.route_ids().map(|id| router.site_config(router.site_of(id)).host.clone()).collect();

        // Stats: frontends = listeners, backends = routes, servers = their pool members.
        let mut sb = uniproxy_stats::RegistryBuilder::new();
        let http = sb.frontend("http");
        let https = sb.frontend("https");
        let mut backends = Vec::with_capacity(routes.len());
        let mut servers = Vec::with_capacity(routes.len());
        let mut per_site = std::collections::HashMap::<&str, usize>::new();
        let mut backend_names = Vec::with_capacity(routes.len());
        for (i, r) in routes.iter().enumerate() {
            let n = per_site.entry(route_names[i].as_str()).or_insert(0);
            backend_names.push(format!("{}#{}", route_names[i], *n));
            let be = sb.backend(format!("{}#{}", route_names[i], *n));
            *n += 1;
            backends.push(be);
            servers.push(match r {
                RouteRt::Proxy(p) => p
                    .pool
                    .servers()
                    .iter()
                    .enumerate()
                    .map(|(k, srv)| sb.server(be, format!("{}#{k}", srv.addr), srv.backup))
                    .collect(),
                RouteRt::Redirect { .. } => Vec::new(),
            });
        }
        let stats = Arc::new(sb.build(opts.threads.max(1)).map_err(|e| format!("stats: {e}"))?);
        let ids = StatIds { http, https, backends, servers };
        let site_hosts = config.sites.iter().map(|s| s.host.clone()).collect();

        // ACLs and rules, all errors at once with file:line.
        use uniproxy_rules::Phase;
        let mut errors = Vec::new();
        let mut warnings = Vec::new();
        let userlists = build_userlists(config, &mut errors, &mut warnings);
        let stick_tables = Arc::new(crate::stick::build_tables(config, opts.threads, &mut errors));
        check_userlist_refs(config, &userlists, &mut errors);
        let mut site_rules = Vec::with_capacity(config.sites.len());
        for site in &config.sites {
            let mut acls = uniproxy_acl::cond::AclSet::new();
            if let Some(dir) = &opts.config_dir {
                acls = acls.with_base_dir(dir.clone());
            }
            for a in &site.acls {
                if let Err(e) = acls.add_line(&format!("acl {} {}", a.name, a.body.text)) {
                    errors.push(format!("{}:{}: acl {}: {}", a.body.file, a.body.line, a.name, e.message));
                }
            }
            let tarpit = site.tarpit;
            let req_lens = slot_lens(&site.captures.request);
            let resp_lens = slot_lens(&site.captures.response);
            let req = compile_rules(&site.http_request, &acls, Phase::Request, tarpit, &mut errors).with_capture_lens(&req_lens);
            let resp = compile_rules(&site.http_response, &acls, Phase::Response, tarpit, &mut errors).with_capture_lens(&resp_lens);
            let after = compile_rules(&site.http_after_response, &acls, Phase::AfterResponse, tarpit, &mut errors)
                .with_capture_lens(&resp_lens);
            site_rules.push(SiteRules { acls, req, resp, after });
        }
        let mut route_rules = Vec::with_capacity(router.route_count());
        let mut route_after = Vec::with_capacity(router.route_count());
        for id in router.route_ids() {
            let r = router.route_config(id);
            let acls = &site_rules[router.site_of(id).index()].acls;
            let tarpit = route_tarpit(r);
            let site_cfg = &config.sites[router.site_of(id).index()];
            let req_lens = slot_lens(&site_cfg.captures.request);
            let resp_lens = slot_lens(&site_cfg.captures.response);
            let req = compile_rules(&r.http_request, acls, Phase::Request, tarpit, &mut errors).with_capture_lens(&req_lens);
            let resp = compile_rules(&r.http_response, acls, Phase::Response, tarpit, &mut errors).with_capture_lens(&resp_lens);
            route_after.push(
                compile_rules(&r.http_after_response, acls, Phase::AfterResponse, tarpit, &mut errors)
                    .with_capture_lens(&resp_lens),
            );
            route_rules.push((req, resp));
        }
        let mut route_pins = Vec::with_capacity(router.route_count());
        for id in router.route_ids() {
            let r = router.route_config(id);
            let acls = &site_rules[router.site_of(id).index()].acls;
            let mut pins = RoutePins::default();
            if let uniproxy_config::model::Action::Proxy(p) = &r.action {
                for u in &p.use_server {
                    let Some(idx) = p.backends.iter().position(|b| b.name.as_deref() == Some(u.server.as_str())) else {
                        errors.push(format!("use_server: нет бэкенда \"{}\"", u.server));
                        continue;
                    };
                    match compile_condition(u.cond.as_deref(), acls, &mut errors) {
                        Some(c) => pins.use_server.push((idx, c)),
                        None if u.cond.is_none() => pins.use_server.push((idx, None)),
                        None => {}
                    }
                }
                for c in p.force_persist.iter().flat_map(|t| compile_condition(Some(t), acls, &mut errors).flatten()) {
                    pins.force_persist.push(c);
                }
                for c in p.ignore_persist.iter().flat_map(|t| compile_condition(Some(t), acls, &mut errors).flatten()) {
                    pins.ignore_persist.push(c);
                }
            }
            route_pins.push(pins);
        }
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
        // `capture <expr> id <n>` must name a declared slot (`captures` without a header).
        for (site, sr) in config.sites.iter().zip(&site_rules) {
            check_capture_ids(&site.host, &sr.req, &site.captures.request, &mut errors);
            check_capture_ids(&site.host, &sr.resp, &site.captures.response, &mut errors);
            check_capture_ids(&site.host, &sr.after, &site.captures.response, &mut errors);
        }
        for id in router.route_ids() {
            let site = &config.sites[router.site_of(id).index()];
            let (req, resp) = &route_rules[id.index()];
            check_capture_ids(&site.host, req, &site.captures.request, &mut errors);
            check_capture_ids(&site.host, resp, &site.captures.response, &mut errors);
            check_capture_ids(&site.host, &route_after[id.index()], &site.captures.response, &mut errors);
        }
        let mut site_ext = Vec::with_capacity(config.sites.len());
        for (site, rules) in config.sites.iter().zip(&site_rules) {
            let unique_id = match &site.unique_id {
                Some(u) => match uniproxy_rules::LogFmt::compile(&u.format, &rules.acls, false) {
                    Ok(fmt) => Some(crate::site_opts::UniqueIdRt { fmt, header: u.header.clone() }),
                    Err(e) => {
                        errors.push(format!("site {}: unique_id format: {e}", site.host));
                        None
                    }
                },
                None => None,
            };
            site_ext.push(crate::site_opts::SiteExt {
                options: site.options.clone(),
                unique_id,
                captures: site.captures.clone(),
                rules_see_body: crate::site_opts::rules_see_body(site),
            });
        }
        let mut rule_pages = Vec::new();
        for sr in &site_rules {
            rule_pages.extend(sr.req.error_pages());
            rule_pages.extend(sr.resp.error_pages());
        }
        for (req, resp) in &route_rules {
            rule_pages.extend(req.error_pages());
            rule_pages.extend(resp.error_pages());
        }
        let error_store = match crate::errors::ErrorStore::build(config, opts.config_dir.as_deref(), &rule_pages) {
            Ok(store) => store,
            Err(es) => {
                errors.extend(es);
                crate::errors::ErrorStore::default()
            }
        };
        if !errors.is_empty() {
            return Err(errors.join("\n"));
        }
        Ok(HttpService {
            route_after,
            errors: error_store,
            site_ext,
            site_hosts,
            stats,
            ids,
            route_names,
            backend_names,
            started: std::time::Instant::now(),
            live: std::sync::atomic::AtomicUsize::new(0),
            api_token: config.api.token.clone(),
            router,
            routes,
            opts,
            limits,
            rate_limits,
            log_format: config.log.format.clone(),
            log_fmt: match &config.log.format {
                LogFormat::Haproxy(text) => {
                    let text = match text.as_str() {
                        "httplog" => uniproxy_rules::logfmt::builtin::HTTPLOG,
                        "clf" => uniproxy_rules::logfmt::builtin::HTTPLOG_CLF,
                        "httpslog" => uniproxy_rules::logfmt::builtin::HTTPSLOG,
                        t => t,
                    };
                    let acls = uniproxy_acl::cond::AclSet::new();
                    Some(uniproxy_rules::LogFmt::compile_log(text, &acls).map_err(|e| format!("log.format: {e}"))?)
                }
                _ => None,
            },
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
            warnings,
            route_rules,
            route_pins,
        })
    }

    /// Serves ACME HTTP-01 challenges from `store` on plain HTTP, before routing.
    pub fn with_acme_challenges(mut self, store: uniproxy_acme::ChallengeStore) -> Self {
        self.acme = Some(store);
        self
    }

    /// Declares which sites are served over HTTPS on `port`; plain-HTTP requests for them
    /// are redirected unless the site says `http: serve`.
    pub fn with_https(mut self, hosts_with_https: &[String], port: u16) -> Self {
        self.https_sites = (0..self.route_count_sites())
            .map(|i| hosts_with_https.iter().any(|h| *h == self.site_host(i)))
            .collect();
        self.https_port = Some(port);
        self
    }

    fn route_count_sites(&self) -> usize {
        self.rate_limits.len()
    }

    fn site_host(&self, i: usize) -> &str {
        &self.site_hosts[i]
    }

    /// The stats registry (snapshot it for `/metrics`).
    pub fn stats(&self) -> &Arc<uniproxy_stats::Registry> {
        &self.stats
    }

    /// Copies server up/down from the pools into the stats registry (cold path).
    pub fn sync_health(&self) {
        let now = self.stats.now_ms();
        for (r, ids) in self.routes.iter().zip(&self.ids.servers) {
            if let RouteRt::Proxy(p) = r {
                for (srv, id) in p.pool.servers().iter().zip(ids) {
                    self.stats.set_server_up(*id, srv.is_up(), now);
                }
            }
        }
    }

    /// Pools that need health checks (run them on one thread).
    pub fn health_tasks(&self) -> Vec<(Arc<Pool>, CheckParams)> {
        self.routes
            .iter()
            .filter_map(|r| match r {
                RouteRt::Proxy(p) => Some((p.pool.clone(), p.health.clone()?)),
                RouteRt::Redirect { .. } => None,
            })
            .collect()
    }
}

/// Per-thread state: pickers for every route and the idle server connections.
pub struct Worker {
    pub(crate) svc: Arc<HttpService>,
    pub(crate) pickers: Vec<Option<Picker>>,
    pub(crate) idle: IdlePool,
    pub(crate) log: Option<uniproxy_log::LogHandle>,
    pub(crate) stats: uniproxy_stats::ThreadStats,
    /// Client connections open on this thread.
    pub(crate) live: std::cell::Cell<u32>,
    pub(crate) thread_index: usize,
    /// Per site: this thread's response cache.
    pub(crate) caches: Vec<Option<uniproxy_cache::Cache>>,
}

impl Worker {
    /// `log`: this thread's access-log handle, or `None` to disable access logging.
    pub fn new(svc: Arc<HttpService>, thread_index: usize, log: Option<uniproxy_log::LogHandle>) -> Worker {
        let pickers = svc
            .routes
            .iter()
            .map(|r| match r {
                RouteRt::Proxy(p) => Some(p.pool.picker(thread_index)),
                RouteRt::Redirect { .. } => None,
            })
            .collect();
        let idle = IdlePool::new(svc.opts.max_idle_per_server, Duration::from_secs(30));
        let stats = svc.stats.thread(thread_index).expect("one HTTP worker per thread index");
        let caches = svc
            .site_caches
            .iter()
            .map(|c| c.and_then(|c| uniproxy_cache::Cache::new(c).ok()))
            .collect();
        Worker { svc, pickers, idle, log, stats, live: std::cell::Cell::new(0), thread_index, caches }
    }

    /// The statistics frontend a client connection belongs to.
    pub(crate) fn frontend(&self, conn: &crate::client_conn::ClientConn) -> uniproxy_stats::FrontendId {
        if conn.tls.is_some() { self.svc.ids.https } else { self.svc.ids.http }
    }
}
