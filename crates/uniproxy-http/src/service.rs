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

pub(crate) enum RouteRt {
    Proxy {
        pool: Arc<Pool>,
        connect: Duration,
        request: Duration,
        idle: Duration,
        /// How long a request waits for a free server when all are at `max_connections`.
        queue: Duration,
        /// The site's compression policy, when it compresses.
        compress: Option<Arc<uniproxy_compress::Policy>>,
        /// What `balance: uri` / `header:<name>` hashes.
        hash_by: Option<HashBy>,
        health: Option<CheckParams>,
    },
    Redirect { to: String, code: u16 },
}

/// Everything immutable the HTTP proxy needs; built once per config, shared by threads.
/// Compiled ACLs and rule lists of one site.
pub(crate) struct SiteRules {
    pub acls: uniproxy_acl::cond::AclSet,
    pub req: uniproxy_rules::RuleSet,
    pub resp: uniproxy_rules::RuleSet,
}

fn compile_rules(
    texts: &[uniproxy_config::model::RuleText],
    acls: &uniproxy_acl::cond::AclSet,
    phase: uniproxy_rules::Phase,
    errors: &mut Vec<String>,
) -> uniproxy_rules::RuleSet {
    let lines: Vec<(&str, uniproxy_rules::Pos)> = texts
        .iter()
        .map(|t| (t.text.as_str(), uniproxy_rules::Pos { file: t.file.clone(), line: t.line as u32 }))
        .collect();
    match uniproxy_rules::RuleSet::parse(&lines, acls, phase) {
        Ok(r) => r,
        Err(es) => {
            errors.extend(es.iter().map(|e| format!("{}: {}", e.pos, e.message)));
            uniproxy_rules::RuleSet::parse(&[], acls, phase).expect("empty rule set")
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
    /// The path, without the query (HAProxy `balance uri`).
    Uri,
    /// The first value of this header, lowercase name (HAProxy `balance hdr(<name>)`).
    Header(String),
}

impl HashBy {
    /// The key for a request; `None` (header absent) falls back to round-robin.
    pub(crate) fn key(&self, target: &[u8], headers: &[uniproxy_h1::Header<'_>]) -> Option<u64> {
        use uniproxy_core::hashing::{HashFunc, gen_hash};
        let bytes: &[u8] = match self {
            HashBy::Uri => {
                // origin-form path; absolute-form targets hash their path too.
                let origin = match target.windows(3).position(|w| w == b"://") {
                    Some(i) => target[i + 3..].iter().position(|&b| b == b'/').map_or(&b"/"[..], |j| &target[i + 3 + j..]),
                    None => target,
                };
                origin.split(|&b| b == b'?').next().unwrap_or(origin)
            }
            HashBy::Header(name) => headers.iter().find(|h| h.name.eq_ignore_ascii_case(name.as_bytes()))?.value,
        };
        // Deterministic (not keyed): every proxy of a cluster sends a URI to the same server.
        Some(u64::from(gen_hash(HashFunc::Wt6, true, bytes)))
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
    pub(crate) stick_tables: crate::stick::Tables,
    /// Userlists by name (`http_auth(<name>)`).
    pub(crate) userlists: std::collections::HashMap<String, Arc<uniproxy_auth::Userlist>>,
    /// Non-fatal findings while building (plaintext passwords, ...), for the operator.
    pub warnings: Vec<String>,
    /// Per route: (`http_request`, `http_response`) rules.
    pub(crate) route_rules: Vec<(uniproxy_rules::RuleSet, uniproxy_rules::RuleSet)>,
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
                            })
                        })
                        .collect::<Result<Vec<_>, String>>()?;
                    RouteRt::Proxy {
                        pool: Pool::with_limits(servers, algo),
                        queue: p.timeouts.queue,
                        hash_by: match &p.balance {
                            uniproxy_config::model::Balance::Uri => Some(HashBy::Uri),
                            uniproxy_config::model::Balance::Header(h) => Some(HashBy::Header(h.to_ascii_lowercase())),
                            _ => None,
                        },
                        compress: router.site_config(router.site_of(id)).compress.as_ref().map(|c| Arc::new(policy_of(c))),
                        connect: p.timeouts.connect,
                        request: p.timeouts.request,
                        idle: p.timeouts.idle,
                        health: p.health.enabled.then(|| CheckParams::from(&p.health)),
                    }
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
                RouteRt::Proxy { pool, .. } => pool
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
        let stick_tables = crate::stick::build_tables(config, opts.threads, &mut errors);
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
            let req = compile_rules(&site.http_request, &acls, Phase::Request, &mut errors);
            let resp = compile_rules(&site.http_response, &acls, Phase::Response, &mut errors);
            site_rules.push(SiteRules { acls, req, resp });
        }
        let mut route_rules = Vec::with_capacity(router.route_count());
        for id in router.route_ids() {
            let r = router.route_config(id);
            let acls = &site_rules[router.site_of(id).index()].acls;
            let req = compile_rules(&r.http_request, acls, Phase::Request, &mut errors);
            let resp = compile_rules(&r.http_response, acls, Phase::Response, &mut errors);
            route_rules.push((req, resp));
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
        if !errors.is_empty() {
            return Err(errors.join("\n"));
        }
        Ok(HttpService {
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
                        t => t,
                    };
                    let acls = uniproxy_acl::cond::AclSet::new();
                    Some(uniproxy_rules::LogFmt::compile_log(text, &acls).map_err(|e| format!("log.format: {e}"))?)
                }
                _ => None,
            },
            epoch: std::time::Instant::now(),
            acme: None,
            https_sites: Vec::new(),
            https_port: None,
            site_rules,
            site_caches,
            client_auth_required: config.sites.iter().map(|s| s.client_auth.as_ref().is_some_and(|c| c.required)).collect(),
            userlists,
            stick_tables,
            warnings,
            route_rules,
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
            if let RouteRt::Proxy { pool, .. } = r {
                for (srv, id) in pool.servers().iter().zip(ids) {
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
                RouteRt::Proxy { pool, health: Some(h), .. } => Some((pool.clone(), h.clone())),
                _ => None,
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
                RouteRt::Proxy { pool, .. } => Some(pool.picker(thread_index)),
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
}
