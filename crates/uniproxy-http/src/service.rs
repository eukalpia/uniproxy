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
        }
    }
}

pub(crate) enum RouteRt {
    Proxy { pool: Arc<Pool>, connect: Duration, request: Duration, idle: Duration, health: Option<CheckParams> },
    Redirect { to: String, code: u16 },
}

/// Everything immutable the HTTP proxy needs; built once per config, shared by threads.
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
    pub(crate) opts: HttpOptions,
    pub(crate) limits: Limits,
    /// Per site (by `SiteId::index`).
    pub(crate) rate_limits: Vec<Option<SiteLimit>>,
    pub(crate) log_format: LogFormat,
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
                        .map(|b| Ok((resolve(&b.addr)?, b.weight, b.backup)))
                        .collect::<Result<Vec<_>, String>>()?;
                    RouteRt::Proxy {
                        pool: Pool::new(servers, algo),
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
        for (i, r) in routes.iter().enumerate() {
            let n = per_site.entry(route_names[i].as_str()).or_insert(0);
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
        Ok(HttpService {
            site_hosts,
            stats,
            ids,
            route_names,
            router,
            routes,
            opts,
            limits,
            rate_limits,
            log_format: config.log.format,
            epoch: std::time::Instant::now(),
            acme: None,
            https_sites: Vec::new(),
            https_port: None,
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
    /// Client connections open on this thread, and this thread's share of the limit.
    pub(crate) live: std::cell::Cell<u32>,
    pub(crate) max_live: u32,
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
        let max_live = svc.opts.max_connections.div_ceil(svc.opts.threads.max(1) as u32).max(1);
        Worker { svc, pickers, idle, log, stats, live: std::cell::Cell::new(0), max_live }
    }
}
