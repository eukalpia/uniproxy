//! Configuration of the HTTP proxy: routes compiled to server pools, shared by threads.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use uniproxy_config::Config;
use uniproxy_config::model::{Action, Address};
use uniproxy_core::health::CheckParams;
use uniproxy_core::lb::{Algo, Picker, Pool};
use uniproxy_h1::Limits;
use uniproxy_route::Router;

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
    /// Idle connections kept per server per thread.
    pub max_idle_per_server: usize,
    /// Whether this listener terminates TLS (sets `X-Forwarded-Proto`).
    pub tls: bool,
}

impl Default for HttpOptions {
    fn default() -> Self {
        HttpOptions {
            head_timeout: Duration::from_secs(10),
            keepalive_timeout: Duration::from_secs(60),
            max_head: 16 * 1024,
            max_body: None,
            max_response_head: 64 * 1024,
            max_idle_per_server: 64,
            tls: false,
        }
    }
}

pub(crate) enum RouteRt {
    Proxy { pool: Arc<Pool>, connect: Duration, request: Duration, idle: Duration, health: Option<CheckParams> },
    Redirect { to: String, code: u16 },
}

/// Everything immutable the HTTP proxy needs; built once per config, shared by threads.
pub struct HttpService {
    pub(crate) router: Router,
    pub(crate) routes: Vec<RouteRt>,
    pub(crate) opts: HttpOptions,
    pub(crate) limits: Limits,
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
        let limits = Limits { max_head_bytes: opts.max_head, ..Limits::default() };
        Ok(HttpService { router, routes, opts, limits })
    }

    /// Pools that need health checks (run them on one thread).
    pub fn health_tasks(&self) -> Vec<(Arc<Pool>, CheckParams)> {
        self.routes
            .iter()
            .filter_map(|r| match r {
                RouteRt::Proxy { pool, health: Some(h), .. } => Some((pool.clone(), *h)),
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
}

impl Worker {
    pub fn new(svc: Arc<HttpService>, thread_index: usize) -> Worker {
        let pickers = svc
            .routes
            .iter()
            .map(|r| match r {
                RouteRt::Proxy { pool, .. } => Some(pool.picker(thread_index)),
                RouteRt::Redirect { .. } => None,
            })
            .collect();
        let idle = IdlePool::new(svc.opts.max_idle_per_server, Duration::from_secs(30));
        Worker { svc, pickers, idle }
    }
}
