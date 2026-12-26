//! Compiling the configuration into an [`HttpService`]. Every error in rules, ACLs, tables and
//! pages is collected, so that one run reports them all.

use uniproxy_config::model::{Backend, ByName, FastcgiAppDef, FastcgiSource, ListenOptions, Proxy, ServerCookie, Site};
use uniproxy_acl::cond::AclSet;
use uniproxy_core::announce::Introduction;
use uniproxy_core::front_rules::FrontRules;
use uniproxy_core::gate::{Frontend, Gate, Global};
use uniproxy_core::health::ChecksBuilder;
use uniproxy_core::mail::Alert;
use uniproxy_core::lb::{Addrs, ServerSpec};
use uniproxy_core::upstream::TlsBuilder;
use uniproxy_rules::{Phase, RuleSet};

use super::*;

#[path = "track_links.rs"]
mod track_links;
use track_links::link_tracks;
#[path = "names.rs"]
mod names;
use crate::errors::ErrorStore;
use crate::files::Files;
use crate::front::Front;
use crate::site_opts::{BodyWatch, CaptureSlots, SiteExt, UniqueIdRt};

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
        opts.max_compressions = config.limits.max_compressions;
        opts.max_compression_cpu = config.limits.max_compression_cpu;
        opts.head_timeout = config.limits.header_timeout;
        opts.keepalive_timeout = config.limits.keepalive_timeout;
        opts.close_spread = config.run.close_spread;
        opts.handshake_timeout = config.limits.handshake_timeout.unwrap_or(config.limits.header_timeout);
        opts.h2 = crate::h2::settings::server(&config.limits.http2, config.limits.max_header_fields);
        opts.h2_client = crate::h2::settings::client(&config.limits.http2_upstream, config.limits.max_header_fields);
        opts.h2_enabled = config.limits.http2.enabled;
        opts.h3 = crate::h3::settings::Http3::of(&config.limits);
        let router = Router::build(config);
        let mut acls = uniproxy_acl::cond::AclSet::new()
            .with_tables(config.stick_tables.iter().map(|t| t.name.clone()))
            .with_lists(Arc::clone(&opts.lists));
        if let Some(dir) = &opts.config_dir {
            acls = acls.with_base_dir(dir);
        }
        let bandwidth = match opts.bandwidth.take() {
            Some(limits) => limits,
            None => uniproxy_core::pace::limits(&config.bandwidth, &acls)?,
        };
        let acls = acls.with_bandwidth(bandwidth);
        let route_names = names::of_routes(&router)?;
        let state_files: Vec<(String, std::path::PathBuf)> = router
            .route_ids()
            .enumerate()
            .filter_map(|(i, id)| match &router.route_config(id).action {
                uniproxy_config::model::Action::Proxy(p) => match &p.server_state {
                    uniproxy_config::model::PoolState::File(file) => Some((route_names[i].clone(), file.clone())),
                    _ => None,
                },
                _ => None,
            })
            .collect();
        let routes = routes(&router, &opts, &acls, servers, &route_names, &frontends_maxconn(config))?;
        let Statistics { registry: stats, ids, backends } = statistics(&routes, &route_names, opts.threads)?;

        let (mut errors, mut warnings) = (Vec::new(), Vec::new());
        let userlists = build_userlists(config, &mut errors, &mut warnings);
        let (stick_tables, epoch) = match opts.stick.take() {
            Some(shared) => (shared.tables, shared.epoch),
            None => (Arc::new(crate::stick::build_tables(config, opts.threads, &mut errors)), std::time::Instant::now()),
        };
        check_userlist_refs(config, &userlists, &mut errors);
        let acls = acls.with_names(names::of_rules(&route_names, &routes));
        let route_fastcgi = router
            .route_ids()
            .zip(&route_names)
            .map(|(id, name)| fastcgi_of_route(&router.route_config(id).action, name, &config.fastcgi_apps, &acls, &mut errors))
            .collect();
        let stick = (!stick_tables.is_empty()).then(|| uniproxy_core::stick::Shared { tables: Arc::clone(&stick_tables), epoch });
        let spoe_registry = match uniproxy_core::agents::compile_registry(config, &acls) {
            Ok(reg) => reg,
            Err(e) => {
                errors.push(e);
                uniproxy_rules::spoe::SpoeRegistry::new()
            }
        };
        let mut front = FrontRules::compile(&config.listen.acls, &config.listen.tcp_request, &config.listen.quic_initial, acls.clone())
            .unwrap_or_else(|e| {
                errors.push(e);
                None
            })
            .map(|rules| Front { rules, stick });
        if let Some(f) = front.as_mut()
            && let Err(e) = f.rules.bind_spoe(&spoe_registry)
        {
            errors.push(e);
        }
        let mut site_rules: Vec<SiteRules> = config.sites.iter().map(|s| rules_of_site(s, acls.clone(), &mut errors)).collect();
        let mut route_rules: Vec<RouteRules> =
            router.route_ids().map(|id| rules_of_route(&router, id, &mut site_rules, &mut errors)).collect();
        let route_on_server = attach_spoe(config, &router, &spoe_registry, &mut site_rules, &mut route_rules, &mut errors);
        let route_pins = router.route_ids().map(|id| pins_of_route(&router, id, &routes, &site_rules, &mut errors)).collect();
        let route_sticks = router.route_ids().map(|id| sticks_of_route(&router, id, &routes, &site_rules, &stick_tables, &mut errors)).collect();
        let mut site_ext: Vec<SiteExt> = config.sites.iter().zip(&site_rules).map(|(s, r)| extras_of_site(s, r, &mut errors)).collect();
        // The last route of a site, if it takes whatever comes.
        for id in router.route_ids() {
            let (route, ext) = (router.route_config(id), &mut site_ext[router.site_of(id).index()]);
            if route.by_name == ByName::Only {
                continue;
            }
            let taken_by = match &routes[id.index()] {
                RouteRt::Use(UseRoute::Known(route)) => Some(*route),
                RouteRt::Use(UseRoute::Named(_)) => None,
                RouteRt::Proxy(_) | RouteRt::Redirect { .. } => Some(id.index()),
            };
            ext.default_route = taken_by.filter(|_| route.matcher.takes_all());
        }
        let nameable = router.route_ids().map(|id| router.route_config(id)).zip(0..).filter(|(r, _)| r.by_name != ByName::No);
        let routes_for_requests = nameable.filter_map(|(r, i)| Some((r.name.as_ref()?.name.clone(), i))).collect();
        let route_conds = router.route_ids().map(|id| cond_of_route(&router, id, &site_rules, &mut errors)).collect();
        let route_body = router.route_ids().zip(&route_rules).map(|(id, r)| BodyWatch::of(router.route_config(id).http_request.iter(), &r.req)).collect();
        let site_caches = caches(config, &mut errors);
        let forward_auth = crate::forward_auth::ForwardAuths::compile(config, &router, &route_names, &routes, &mut errors);
        let pages = error_pages(config, &opts, &site_rules, &route_rules, &mut errors);
        // `debug` writes to the access log: without one, its lines would go nowhere.
        let uses_debug = site_rules.iter().flat_map(|s| [&s.req, &s.resp, &s.after]).any(RuleSet::uses_debug)
            || route_rules.iter().flat_map(|r| [&r.req, &r.resp, &r.after]).any(RuleSet::uses_debug);
        if uses_debug && config.log.access == uniproxy_config::model::AccessLog::Off {
            errors.push("debug writes to the log: set `log.access` to stdout, stderr or a file".to_owned());
        }
        // `do-resolve` names a `resolvers` section, which must be there.
        let named: Vec<&str> = config.resolvers.iter().map(|(name, _)| name.as_str()).collect();
        let profiles: Vec<&str> = config.log_profiles.iter().map(|(name, _)| name.as_str()).collect();
        let loggers: Vec<&str> = config.loggers.iter().map(|(name, _)| name.as_str()).collect();
        let sets = site_rules.iter().flat_map(|s| [&s.req, &s.resp, &s.after]).chain(route_rules.iter().flat_map(|r| [&r.req, &r.resp, &r.after]));
        for set in sets {
            for (name, pos) in set.resolvers_used().filter(|(name, _)| !named.contains(name)) {
                errors.push(format!("{pos}: do-resolve: нет секции resolvers \"{name}\""));
            }
            for (name, pos) in set.log_profiles_used().filter(|(name, _)| !profiles.contains(name)) {
                errors.push(format!("{pos}: do-log: нет секции log_profiles \"{name}\""));
            }
            for (name, pos) in set.loggers_used().filter(|(name, _)| !loggers.contains(name)) {
                errors.push(format!("{pos}: do-log to: нет секции loggers \"{name}\""));
            }
        }
        if !errors.is_empty() {
            return Err(errors.join("\n"));
        }
        // Last: it starts a thread.
        let tracing = crate::trace::Tracer::of(config, &router, opts.config_dir.as_deref())?;
        let keeps_state = !stick_tables.is_empty()
            || front.as_ref().is_some_and(|f| f.rules.leaves_state())
            || names::reads_last_rule(config)
            || site_ext.iter().any(|s| s.unique_id.is_some() || s.captures.iter().any(|c| c.count > 0))
            || site_rules.iter().flat_map(|s| [&s.req, &s.switching, &s.resp, &s.after]).any(RuleSet::leaves_state)
            || route_rules.iter().flat_map(|r| [&r.req, &r.resp, &r.after]).any(RuleSet::leaves_state)
            || route_on_server.iter().any(RuleSet::leaves_state);
        let mut route_after = Vec::with_capacity(route_rules.len());
        let mut route_main = Vec::with_capacity(route_rules.len());
        for r in route_rules {
            route_after.push(r.after);
            route_main.push((r.req, r.resp));
        }
        let hosts: Vec<String> = config.sites.iter().map(|s| s.host.clone()).collect();
        let log_routes = config.log_routes()?;
        let log = crate::log_line::LogLayouts::of(&log_routes, &hosts, config.log.separate_errors, &acls)?;
        let log_profiles = crate::log_line::compile_profiles(&config.log_profiles, &acls, &log_routes.profile_tags)?;
        // Every rule, ACL, health check and log format is compiled now: tell the handshakes.
        uniproxy_core::greeting::keep_what_rules_read();
        let global = Global::of(&config.limits);
        let gate = |tls: bool, o: &ListenOptions| {
            let limits = Frontend {
                max_connections: o.max_connections.unwrap_or(config.limits.max_connections),
                max_per_second: o.max_connections_per_second.unwrap_or(0),
                tls,
            };
            Gate::of(names::FRONTENDS[usize::from(tls)], limits, global.clone())
        };
        let gates = [gate(false, &config.listen.http_opts), gate(true, &config.listen.https_opts)];
        let listener = |o: &ListenOptions| Listener { id: o.names.id, name: o.names.name.clone() };
        let listeners = [listener(&config.listen.http_opts), listener(&config.listen.https_opts)];
        Ok(HttpService {
            gates,
            listeners,
            route_after,
            errors: pages,
            site_ext,
            site_hosts: config.sites.iter().map(|s| s.host.clone()).collect(),
            stats,
            ids,
            routes_by_name: route_names.iter().cloned().zip(0..).collect(),
            route_names,
            state_files,
            backends,
            router,
            routes,
            // One long cookie may take all the room that there is for a head.
            limits: Limits {
                max_head_bytes: opts.max_head,
                max_headers: config.limits.max_header_fields as usize,
                max_target_len: opts.max_head,
                max_header_value_len: opts.max_head,
                ..Limits::default()
            },
            rate_limits: config.sites.iter().map(|s| rate_limit(s, opts.threads)).collect(),
            opts,
            log_asks_of_server: log.asks_of_server,
            log,
            log_profiles,
            epoch,
            acme: None,
            lookups: Arc::new(uniproxy_core::names::lookup::LookupSet::default()),
            trusted_proxies: config.trusted_proxies.clone(),
            https_sites: Vec::new(),
            crt: None,
            https_port: None,
            alt_svc: None,
            site_rules,
            site_caches,
            client_auth: config.sites.iter().map(|s| s.client_auth.as_ref().map(|c| c.required)).collect(),
            userlists,
            stick_tables,
            front,
            keeps_state,
            tracing,
            warnings,
            route_rules: route_main,
            route_on_server,
            route_conds,
            routes_for_requests,
            route_body,
            route_pins,
            route_sticks,
            route_fastcgi,
            forward_auth,
        })
    }
}

/// The maxconn of the frontends that reach an HTTP route: each HTTP and HTTPS listener, at its own
/// `max_connections` or the global one. HAProxy's automatic `fullconn` is 10 % of their sum.
fn frontends_maxconn(config: &Config) -> u64 {
    let of = |on: bool, own: Option<u32>| on.then(|| u64::from(own.unwrap_or(config.limits.max_connections)));
    [of(config.listen.http.is_some(), config.listen.http_opts.max_connections), of(config.listen.https.is_some(), config.listen.https_opts.max_connections)]
        .into_iter()
        .flatten()
        .sum()
}

fn routes(router: &Router, opts: &HttpOptions, acls: &AclSet, servers: Servers<'_>, route_names: &[String], frontends: &u64) -> Result<Vec<RouteRt>, String> {
    let mut tls = TlsBuilder::new(opts.config_dir.clone());
    let mut out = Vec::new();
    // Per proxy route: the index of its first server for each backend, for `track`.
    let mut firsts: Vec<Option<Vec<usize>>> = Vec::new();
    for (i, id) in router.route_ids().enumerate() {
        match &router.route_config(id).action {
            Action::Redirect(r) => {
                out.push(RouteRt::Redirect { to: r.to.clone(), code: r.code });
                firsts.push(None);
            }
            Action::Use(name) => {
                out.push(RouteRt::Use(use_route(name, route_names, acls)?));
                firsts.push(None);
            }
            Action::Proxy(p) => {
                let site = router.site_config(router.site_of(id));
                let codings = (site.compress.as_ref(), site.decompress.as_ref());
                let alert = route_alert(router, id, &route_names[i], p, opts)?;
                let (mut route, first) = proxy_route(p, codings, &mut tls, acls, servers, (alert, &route_names[i]), *frontends)?;
                route.files = p.files.as_ref().map(|f| Files::new(f, &router.route_config(id).matcher.path, p.backends.is_empty(), opts.config_dir.as_deref()));
                out.push(RouteRt::Proxy(Box::new(route)));
                firsts.push(Some(first));
            }
        }
    }
    link_tracks(router, &out, &firsts)?;
    Ok(out)
}

/// `use_route`: the index of the route of that name, or the format that gives the name.
fn use_route(name: &uniproxy_config::model::RuleText, route_names: &[String], acls: &AclSet) -> Result<UseRoute, String> {
    let at = |e: String| format!("{}:{}:{}: use_route: {e}", name.file, name.line, name.col);
    if name.text.contains('%') {
        let format = uniproxy_rules::LogFmt::compile(&name.text, acls, false).map_err(|e| at(e.to_string()))?;
        return Ok(UseRoute::Named(Box::new(format)));
    }
    let known = route_names.iter().position(|n| *n == name.text);
    known.map(UseRoute::Known).ok_or_else(|| at(format!("нет маршрута с именем \"{}\"", name.text)))
}

/// The mail alerts of a route, if it has any: its texts name the site and the route.
fn route_alert(router: &Router, id: uniproxy_route::RouteId, route_name: &str, p: &Proxy, opts: &HttpOptions) -> Result<Option<Alert>, String> {
    let Some(a) = &p.alerts else { return Ok(None) };
    let Some(mail) = &opts.mail else {
        return Err(format!("{route_name}: alerts without a mailers section"));
    };
    let label = match &router.route_config(id).name {
        Some(own) => format!("{}/{}", router.site_config(router.site_of(id)).host, own.name),
        None => route_name.to_string(),
    };
    mail.alert(a, &label).map(Some)
}

/// A proxy route, and the index of its first server for each backend (a backend with replicas
/// has several).
fn proxy_route(
    p: &Proxy,
    (compress, decompress): (Option<&uniproxy_config::model::Compress>, Option<&uniproxy_config::model::Decompress>),
    tls_builder: &mut TlsBuilder,
    acls: &AclSet,
    servers: Servers<'_>,
    (alert, name): (Option<Alert>, &str),
    frontends: u64,
) -> Result<(ProxyRoute, Vec<usize>), String> {
    let algo = Algo::try_from(&p.balance).map_err(|e| format!("balance {} is not implemented yet for HTTP routes", e.0))?;
    let mut specs = Vec::new();
    let mut first = Vec::new();
    let mut checks = ChecksBuilder::new(&p.health, &p.backend_tls, acls)?;
    checks.alert(alert);
    // The route's name, as the statistics and `use_route` call it: the state header names servers by it.
    checks.backend(name);
    for b in &p.backends {
        let tls = tls_builder.server(b, &p.backend_tls)?;
        let introduction = Introduction::compile(b, &p.backend_tls, &p.server_socket, acls)?;
        let start = specs.len();
        first.push(start);
        specs.extend(servers(b)?.into_iter().map(|addrs| {
            let cookie = cookie_of(p, b, &addrs);
            ServerSpec { cookie, dynamic: matches!(b.cookie, ServerCookie::Derived), ..ServerSpec::of(b, &p.server_socket, addrs, tls.clone(), introduction.clone()) }
        }));
        checks.add(b, specs.len() - start, tls_builder)?;
    }
    let cookies = p.cookie.as_ref().map(|ck| Arc::new(uniproxy_core::lb::DynamicCookies::new(ck.dynamic_cookie_key.as_deref())));
    let route = ProxyRoute {
        number: p.ident.id,
        guid: p.ident.guid.as_ref().map(|g| g.value.as_str().into()),
        pool: Pool::with_cookies(
            specs,
            algo,
            uniproxy_core::lb::PoolOptions {
                allbackups: p.allbackups,
                fullconn: Some(p.fullconn.unwrap_or_else(|| uniproxy_core::lb::auto_fullconn(frontends))),
                hash: hash_options(&p.hash),
            },
            cookies,
        ),
        queue: p.timeouts.queue,
        hash_by: HashKey::of(&p.balance, &p.hash),
        compress: compress.map(|c| Arc::new(policy_of(c))),
        openings: decompress.map(|d| Arc::new(openings_of(d))),
        connect: p.timeouts.connect,
        request: p.timeouts.request,
        idle: p.timeouts.idle,
        client: p.timeouts.client.unwrap_or(p.timeouts.idle),
        tunnel: (&p.timeouts).into(),
        checks: checks.done(),
        retries: p.retries,
        cookie: p.cookie.as_ref().map(|ck| Arc::new(crate::persist::CookieRt::new(ck))),
        retry_on: p.retry_on.clone(),
        redispatch: p.redispatch,
        persist: p.persist,
        abort_on_close: p.abort_on_close,
        prefer_last_server: p.prefer_last_server,
        pool_max_conn: p.pool_max_conn,
        max_keep_alive_queue: p.max_keep_alive_queue,
        checkcache: p.checkcache,
        pool_purge_delay: p.pool_purge_delay,
        files: None,
        published: Arc::new(std::sync::atomic::AtomicBool::new(!p.be_unpublished)),
    };
    Ok((route, first))
}

/// The cookie that names the server at `addrs`, if the route has cookies. A server without a
/// `cookie:` of its own has none, as in HAProxy: its clients are not sent to it by cookie, and
/// its answers remove the persistence cookie.
/// The cookie that names the server at `addrs`, if the route has cookies and the server has one.
/// Without a `cookie:` of its own it is an id derived from the server's name, as before `off`.
pub(super) fn cookie_of(p: &Proxy, b: &Backend, addrs: &Addrs) -> Option<String> {
    p.cookie.as_ref()?;
    match &b.cookie {
        ServerCookie::Derived => Some(uniproxy_core::cookie::id_of(&addrs.name, None)),
        ServerCookie::Off => None,
        ServerCookie::Named(name) => Some(name.clone()),
    }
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

/// The counters: frontends are the listeners, backends the routes.
struct Statistics {
    registry: Arc<uniproxy_stats::Registry>,
    ids: StatIds,
    /// The routes to servers.
    backends: Vec<overview::Backend>,
}

fn statistics(routes: &[RouteRt], names: &[String], threads: usize) -> Result<Statistics, String> {
    let mut registry = uniproxy_stats::RegistryBuilder::new();
    let [http, https] = names::FRONTENDS.map(|name| registry.frontend(name));
    let mut ids = StatIds { http, https, backends: Vec::new() };
    let mut backends = Vec::new();
    for (route, name) in routes.iter().zip(names) {
        let id = registry.backend(name);
        if let RouteRt::Proxy(p) = route {
            if let Some(guid) = &p.guid {
                registry.backend_guid(id, &**guid);
            }
            backends.push(overview::Backend {
                id,
                name: name.clone(),
                number: p.number,
                guid: p.guid.clone(),
                pool: p.pool.clone(),
                published: Some(p.published.clone()),
            });
        }
        ids.backends.push(id);
    }
    let failed = |e| format!("stats: {e}");
    let registry = Arc::new(registry.build(threads.max(1)).map_err(failed)?);
    backends.iter().try_for_each(|b| overview::count_servers(&registry, b.id, &b.pool)).map_err(failed)?;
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
    let mut slots = [&site.captures.request, &site.captures.response].map(|specs| specs.iter().map(|s| s.len).collect());
    let RouteRules { req, resp, after } = rule_sets(sets, &acls, site.tarpit, site, &mut slots, errors);
    SiteRules { acls, req, switching: RuleSet::empty(Phase::Request), resp, after, slots }
}

/// Binds `send-spoe-group` rules and prepends implicit SPOE event rules for every site and route
/// in HAProxy evaluation order (`flt_spoe.c`). Returns per-route `on-server-session` rule sets.
fn attach_spoe(
    config: &Config,
    router: &Router,
    registry: &uniproxy_rules::spoe::SpoeRegistry,
    site_rules: &mut [SiteRules],
    route_rules: &mut [RouteRules],
    errors: &mut Vec<String>,
) -> Vec<RuleSet> {
    let mut bind = |set: &mut RuleSet| {
        if let Err(es) = set.bind_spoe(registry) {
            errors.extend(es.iter().map(|e| format!("{}: {}", e.pos, e.message)));
        }
    };
    for sr in site_rules.iter_mut() {
        bind(&mut sr.req);
        bind(&mut sr.resp);
        bind(&mut sr.after);
    }
    for rr in route_rules.iter_mut() {
        bind(&mut rr.req);
        bind(&mut rr.resp);
        bind(&mut rr.after);
    }

    let mut route_on_server: Vec<RuleSet> = (0..route_rules.len()).map(|_| RuleSet::empty(Phase::Request)).collect();
    if registry.is_empty() {
        return route_on_server;
    }

    // Track which sites use shorthand single-route form (no explicit routes or route rules)
    // so `on-backend-http-request` attached at site level runs before `site.http_request`.
    let mut site_shorthand = vec![false; config.sites.len()];
    for (s_idx, site) in config.sites.iter().enumerate() {
        let shorthand = site.routes.len() == 1
            && site.routes[0].name.is_none()
            && site.routes[0].http_request.is_empty()
            && site.routes[0].spoe.is_empty();
        site_shorthand[s_idx] = shorthand;
        let engines: Vec<_> = site
            .spoe
            .iter()
            .filter_map(|e| registry.get(&e.text).cloned())
            .collect();
        if engines.is_empty() {
            continue;
        }
        let mut req_events = Vec::new();
        for eng in &engines {
            req_events.push((Arc::clone(eng), "on-client-session", true));
        }
        for eng in &engines {
            req_events.push((Arc::clone(eng), "on-frontend-http-request", false));
        }
        if shorthand {
            for eng in &engines {
                req_events.push((Arc::clone(eng), "on-backend-http-request", false));
            }
        }
        site_rules[s_idx].req.prepend_spoe_events(req_events);

        let switching_events: Vec<_> = engines
            .iter()
            .map(|eng| (Arc::clone(eng), "on-switching-rules", false))
            .collect();
        site_rules[s_idx].switching.prepend_spoe_events(switching_events);
    }

    for id in router.route_ids() {
        let r_idx = id.index();
        let s_idx = router.site_of(id).index();
        let site = &config.sites[s_idx];
        let route = router.route_config(id);

        let site_engines: Vec<_> = site
            .spoe
            .iter()
            .filter_map(|e| registry.get(&e.text).cloned())
            .collect();
        let route_engines: Vec<_> = route
            .spoe
            .iter()
            .filter_map(|e| registry.get(&e.text).cloned())
            .collect();

        // `on-backend-http-request`: site-level (when not shorthand) then route-level.
        let mut be_req_events = Vec::new();
        if !site_shorthand[s_idx] {
            for eng in &site_engines {
                be_req_events.push((Arc::clone(eng), "on-backend-http-request", false));
            }
        }
        for eng in &route_engines {
            be_req_events.push((Arc::clone(eng), "on-backend-http-request", false));
        }
        route_rules[r_idx].req.prepend_spoe_events(be_req_events);

        // `on-server-session`: site-level then route-level.
        let srv_events: Vec<_> = site_engines
            .iter()
            .chain(&route_engines)
            .map(|eng| (Arc::clone(eng), "on-server-session", false))
            .collect();
        route_on_server[r_idx].prepend_spoe_events(srv_events);

        // `on-http-response`: site-level then route-level, prepended to route response rules
        // so both route and site `http_response` rules observe its variables.
        let resp_events: Vec<_> = site_engines
            .iter()
            .chain(&route_engines)
            .map(|eng| (Arc::clone(eng), "on-http-response", false))
            .collect();
        route_rules[r_idx].resp.prepend_spoe_events(resp_events);
    }
    route_on_server
}

fn rules_of_route(router: &Router, id: uniproxy_route::RouteId, site_rules: &mut [SiteRules], errors: &mut Vec<String>) -> RouteRules {
    let (route, site) = (router.route_config(id), router.site_of(id));
    let sets = [&route.http_request, &route.http_response, &route.http_after_response];
    let SiteRules { acls, slots, .. } = &mut site_rules[site.index()];
    rule_sets(sets, acls, route_tarpit(route), router.site_config(site), slots, errors)
}

/// Compiles request, response and after-response rules. `capture ... id` must name a slot that
/// `captures` of the site declares; `capture ... len` adds one to `slots`.
fn rule_sets(
    [req, resp, after]: [&Vec<uniproxy_config::model::RuleText>; 3],
    acls: &uniproxy_acl::cond::AclSet,
    tarpit: Duration,
    site: &Site,
    [of_request, of_response]: &mut [Vec<usize>; 2],
    errors: &mut Vec<String>,
) -> RouteRules {
    let mut compile = |texts, phase, declared: &[uniproxy_config::model::CaptureSpec], slots: &mut Vec<usize>| {
        let set = compile_rules(texts, acls, phase, tarpit, errors);
        check_capture_ids(&site.host, &set, declared, errors);
        check_converter_captures(&site.host, &set, &site.captures, errors);
        set.bind_captures(slots)
    };
    RouteRules {
        req: compile(req, Phase::Request, &site.captures.request, of_request),
        resp: compile(resp, Phase::Response, &site.captures.response, of_response),
        after: compile(after, Phase::AfterResponse, &site.captures.response, of_response),
    }
}

/// `use_server`, `force_persist`, `ignore_persist` and `force_be_switch` of a route.
/// The `if` or `unless` of a route.
fn cond_of_route(router: &Router, id: uniproxy_route::RouteId, site_rules: &[SiteRules], errors: &mut Vec<String>) -> Option<uniproxy_acl::cond::Condition> {
    let c = router.route_config(id).matcher.cond.as_ref()?;
    match site_rules[router.site_of(id).index()].acls.condition(&c.text) {
        Ok(cond) => Some(cond),
        Err(e) => {
            errors.push(format!("{}:{}:{}: условие \"{}\": {}", c.file, c.line, c.col, c.text, e.message));
            None
        }
    }
}

fn pins_of_route(router: &Router, id: uniproxy_route::RouteId, routes: &[RouteRt], site_rules: &[SiteRules], errors: &mut Vec<String>) -> RoutePins {
    let mut pins = RoutePins::default();
    let (Action::Proxy(p), RouteRt::Proxy(route)) = (&router.route_config(id).action, &routes[id.index()]) else { return pins };
    let servers = route.pool.servers();
    let acls = &site_rules[router.site_of(id).index()].acls;
    for u in &p.use_server {
        let Some(at) = p.backends.iter().position(|b| b.name.as_deref() == Some(u.server.as_str())) else {
            errors.push(format!("use_server: нет бэкенда \"{}\"", u.server));
            continue;
        };
        if let Some(cond) = compile_condition(u.cond.as_deref(), acls, errors) {
            // A backend before it may be several servers.
            let server = &servers[p.backends[..at].iter().map(|b| b.replicas.count()).sum::<usize>()];
            server.keep();
            pins.use_server.push((server.clone(), cond));
        }
    }
    let mut conditions = |texts: &[String]| texts.iter().filter_map(|t| compile_condition(Some(t), acls, errors).flatten()).collect();
    pins.force_persist = conditions(&p.force_persist);
    pins.ignore_persist = conditions(&p.ignore_persist);
    pins.force_be_switch = conditions(&p.force_be_switch);
    pins
}

/// The application that the servers of a route run. `route` names one that has no name.
fn fastcgi_of_route(
    action: &Action,
    route: &str,
    apps: &[FastcgiAppDef],
    acls: &uniproxy_acl::cond::AclSet,
    errors: &mut Vec<String>,
) -> Option<Arc<crate::fastcgi::App>> {
    let Action::Proxy(p) = action else { return None };
    let (name, app) = match &p.fastcgi.as_ref()?.source {
        FastcgiSource::Inline(app) => (route, app),
        // Checked when the configuration was read.
        FastcgiSource::Named(name) => (name.as_str(), &apps.iter().find(|a| a.name == *name)?.app),
    };
    crate::fastcgi::App::compile(name, app, acls.clone(), errors)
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
    let servers = routes[id.index()].proxy().map(|r| r.pool.servers().to_vec()).unwrap_or_default();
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
    // What chooses a route by more than its place in the site.
    let named = |r: &uniproxy_config::model::Route| if let Action::Use(name) = &r.action { Some(name.clone()) } else { None };
    let conds: Vec<_> = site.routes.iter().flat_map(|r| [r.matcher.cond.clone(), named(r)]).flatten().collect();
    let slots = |specs: &Vec<_>, lens: &Vec<_>| CaptureSlots { specs: specs.clone(), count: lens.len() };
    SiteExt {
        options: site.options.clone(),
        unique_id,
        captures: [slots(&site.captures.request, &rules.slots[0]), slots(&site.captures.response, &rules.slots[1])],
        body: BodyWatch::of(site.acls.iter().map(|a| &a.body).chain(&site.http_request).chain(&conds), &rules.req),
        default_route: None,
        asks_for_routes: !conds.is_empty() || !rules.switching.is_empty(),
        rules_see_response: crate::site_opts::rules_see_response(site),
        normalizes_uri: rules.req.normalizes_uri(),
    }
}

fn caches(config: &Config, errors: &mut Vec<String>) -> Vec<Option<(uniproxy_cache::CacheConfig, Arc<uniproxy_cache::Forgotten>)>> {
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
    site_caches.into_iter().map(|c| c.map(|c| (c, Arc::default()))).collect()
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

/// Every `capture-req(<n>)` and `capture-res(<n>)` of `set` names a declared slot of its direction.
fn check_converter_captures(
    host: &str,
    set: &uniproxy_rules::RuleSet,
    captures: &uniproxy_config::model::Captures,
    errors: &mut Vec<String>,
) {
    for (response, id) in set.converter_captures() {
        let (name, specs) = if response { ("capture-res", &captures.response) } else { ("capture-req", &captures.request) };
        if !matches!(specs.get(id), Some(spec) if spec.header.is_none()) {
            errors.push(format!("site {host}: {name}({id}) is not a declared capture slot (add `len` without `header` to captures)"));
        }
    }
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

fn algorithm(a: uniproxy_config::model::CompressAlgo) -> uniproxy_compress::Algo {
    use uniproxy_compress::Algo;
    use uniproxy_config::model::CompressAlgo;
    match a {
        CompressAlgo::Brotli => Algo::Brotli,
        CompressAlgo::Gzip => Algo::Gzip,
        CompressAlgo::Deflate => Algo::Deflate,
    }
}

fn openings_of(d: &uniproxy_config::model::Decompress) -> crate::exchange::Openings {
    use uniproxy_config::model::Opening;
    let of = |how| {
        let algorithms = d.algorithms.iter().copied().map(algorithm).collect();
        (how != Opening::Off).then_some(uniproxy_compress::Opening { algorithms, always: how == Opening::Always, ratio: d.max_ratio })
    };
    let offer = d.algorithms.iter().copied().map(|a| algorithm(a).token()).collect::<Vec<_>>().join(", ").into_bytes();
    crate::exchange::Openings { request: of(d.request), response: of(d.response), offer }
}

fn policy_of(c: &uniproxy_config::model::Compress) -> uniproxy_compress::Policy {
    uniproxy_compress::Policy {
        algorithms: c.algorithms.iter().copied().map(algorithm).collect(),
        requests: c.requests.map(algorithm),
        offload: c.offload,
        content_types: c.types.clone(),
        min_size: c.min_size.0,
        level: c.level,
        ..uniproxy_compress::Policy::default()
    }
}
