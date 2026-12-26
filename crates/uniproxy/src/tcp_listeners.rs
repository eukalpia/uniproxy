//! The TCP listeners of the process: each one with its default pool and its routes. A listener
//! is built once and then run on every event-loop thread; the routes are chosen per connection by
//! the rules that are compiled here.

use std::sync::Arc;
use std::time::Duration;

use uniproxy_acl::cond::AclSet;
use uniproxy_config::Config;
use uniproxy_config::model::{Address, Balance, ByName, Instead, ListenOptions, TcpLogging, TcpPool, TcpListener, TcpRoute};
use uniproxy_core::announce::Introduction;
use uniproxy_core::health::{Checks, ChecksBuilder};
use uniproxy_core::lb::{Addrs, Algo, Pool, PoolOptions, ServerSpec};
use uniproxy_core::meter::{Listener, RouteListener};
use uniproxy_core::pipe::Patience;
use uniproxy_core::sockets::Socket;
use uniproxy_core::tcp::{Handshake, TcpProxyConfig};
use uniproxy_core::tcp_rules::{EntryInput, EntryTarget, PoolInput, StickLines, TcpRules, ThenInput, Tuning};
use uniproxy_http::FrontId;
use uniproxy_rt::{Runtime, SharedListener, note};

use crate::services::{Common, alert_of};
use crate::tracks::Tracker;
use crate::{servers, sockopts};

/// One TCP listener, resolved and ready to run on every thread.
pub(crate) struct Tcp {
    /// As `track` calls `pool`.
    pub(crate) name: Option<String>,
    /// Its servers that track another one.
    pub(crate) trackers: Vec<Tracker>,
    /// The pools with a `server_state` file of their own, by their statistics name.
    pub(crate) state_files: Vec<(String, std::path::PathBuf)>,
    pub(crate) shared: SharedListener,
    /// The default pool: the listener's own servers.
    pub(crate) pool: Arc<Pool>,
    pub(crate) checks: Checks,
    /// The routes, in the order of the rules: each with its own pool and checks.
    pub(crate) routes: Vec<Route>,
    pub(crate) cfg: TcpProxyConfig,
    pub(crate) logging: TcpLogging,
    /// HAProxy `id` and `guid` of the listener's proxy.
    pub(crate) number: u32,
    pub(crate) guid: Option<Box<str>>,
    /// The filters at work, for the runtime API.
    pub(crate) filters: Arc<[uniproxy_config::filters::Filter]>,
    /// `socket_stats`
    pub(crate) socket: Option<Arc<Socket>>,
}

/// The routes that have a pool of their own, in order: they are the pools after the default one.
fn own_pools(t: &TcpListener) -> impl Iterator<Item = &TcpRoute> {
    t.routes.iter().filter(|r| r.use_route.is_none())
}

/// The routes as a client meets them, in order. A route with a pool gives it, unless it is only
/// named (`by_name: only`); a `use_route` gives the route it names, or the format that names one.
fn entries_of(t: &TcpListener) -> Vec<EntryInput<'_>> {
    let mut pool = 0;
    let mut out = Vec::new();
    for r in &t.routes {
        let cond = r.cond.as_ref();
        match (&r.use_route, r.by_name) {
            (Some(u), _) if u.text.contains('%') => out.push(EntryInput { cond, target: EntryTarget::Format(u) }),
            (Some(u), _) => out.push(EntryInput { cond, target: EntryTarget::Name(u) }),
            (None, by_name) => {
                pool += 1;
                if by_name != ByName::Only {
                    out.push(EntryInput { cond, target: EntryTarget::Pool(pool) });
                }
            }
        }
    }
    out
}

/// A route of a listener, as it runs.
pub(crate) struct Route {
    pub(crate) name: String,
    pub(crate) pool: Arc<Pool>,
    pub(crate) checks: Checks,
    /// HAProxy `id` and `guid` of the route's pool.
    pub(crate) number: u32,
    pub(crate) guid: Option<Box<str>>,
}

impl Tcp {
    pub(crate) fn name(&self) -> String {
        format!("tcp:{}", self.shared.local_addr())
    }

    /// What the statistics show of it.
    pub(crate) fn listener(&self) -> Listener {
        Listener {
            name: self.name(),
            pool: self.pool.clone(),
            gate: self.cfg.gate.clone(),
            number: self.number,
            guid: self.guid.clone(),
            routes: self.routes.iter().map(|r| RouteListener { name: r.name.clone(), pool: r.pool.clone(), number: r.number, guid: r.guid.clone() }).collect(),
            filters: self.filters.clone(),
            socket: self.socket.clone(),
        }
    }
}

/// Opens a listener, or takes over the one the master opened.
pub(crate) fn listen(runtime: &Runtime, address: &Address, opts: &ListenOptions) -> Result<SharedListener, String> {
    let (addr, sock) = sockopts::listener(address, opts)?;
    runtime.listen_with(addr, &sock, sockopts::accepted_opts(opts)).map_err(|e| sockopts::listen_error(addr, &e))
}

/// The ACLs with the names of the servers in them, as the rules of a listener read them.
pub(crate) fn with_servers(acls: &AclSet, servers: impl IntoIterator<Item = String>) -> AclSet {
    let servers = uniproxy_core::lb::names(servers).into_iter().collect();
    let backends = std::collections::HashMap::from([(String::new(), servers)]);
    acls.clone().with_names(uniproxy_acl::names::Names { backends, ..Default::default() })
}

pub(crate) fn check_resolvers<'a>(config: &Config, used: impl Iterator<Item = (&'a str, &'a uniproxy_rules::Pos)>) -> Result<(), String> {
    let named = |name: &str| config.resolvers.iter().any(|(n, _)| n == name);
    let errors: Vec<String> = used.filter(|(name, _)| !named(name)).map(|(name, pos)| format!("{pos}: do-resolve: нет секции resolvers \"{name}\"")).collect();
    if errors.is_empty() { Ok(()) } else { Err(errors.join("\n")) }
}

/// The pins of a pool that has any: each `use_server` with the first server of its backend.
/// `None` when the pool has none, so that it pays nothing for them.
pub(crate) fn pin_lines<'a>(p: &'a TcpPool, starts: &[usize], servers: &'a [Arc<uniproxy_core::lb::Server>]) -> Option<uniproxy_core::tcp_rules::PinLines<'a>> {
    let hashes = matches!(p.balance, Balance::Hash(_) | Balance::RdpCookie(_));
    let rdp = p.persist_rdp_cookie.is_some();
    if p.use_server.is_empty() && p.force_persist.is_empty() && !p.persist && p.redispatch.is_none() && !hashes && !rdp {
        return None;
    }
    let use_server: Vec<_> = p.use_server.iter().map(|u| (u.server.as_str(), u.cond.as_deref())).collect();
    let of_name = |(b, at): (&uniproxy_config::model::Backend, &usize)| Some((b.name.clone()?, servers.get(*at)?.clone()));
    let named = if use_server.is_empty() { Arc::default() } else { p.backends.iter().zip(starts).filter_map(of_name).collect() };
    Some(uniproxy_core::tcp_rules::PinLines {
        persist_rdp: p.persist_rdp_cookie.as_deref(),
        servers,
        use_server,
        named,
        force_persist: &p.force_persist,
        persist: p.persist,
        redispatch: p.redispatch,
        balance: &p.balance,
        hash: &p.hash,
    })
}

/// What a pool without servers does with its clients.
fn instead_of<'a>(config: &Config, p: &'a TcpPool) -> Option<ThenInput<'a>> {
    Some(match p.instead.as_ref()? {
        Instead::Return(text) => ThenInput::Return(text),
        Instead::Pass(to) => ThenInput::Pass(match to.text.as_str() {
            "http" => FrontId::HTTP,
            "https" => FrontId::HTTPS,
            // (Checked when the configuration was read.)
            name => FrontId::more(config.listen.more.iter().position(|m| m.name == name)?),
        }.index()),
    })
}

/// A pool built from its configuration: its servers, its checks, and where each backend starts in
/// its servers (`use_server` names a backend).
pub(crate) struct Built {
    pub(crate) pool: Arc<Pool>,
    pub(crate) checks: Checks,
    pub(crate) starts: Vec<usize>,
    pub(crate) wanted: Vec<String>,
    tuning: Tuning,
}

/// The tuning of a route's pool: its own timeouts and retries, and the listener's client limits.
fn tuning_of(t: &TcpListener, p: &TcpPool) -> Tuning {
    Tuning {
        connect_timeout: p.timeouts.connect,
        queue_timeout: p.timeouts.queue,
        retries: p.retries,
        abort_on_close: p.abort_on_close,
        patience: Patience::of_tcp(&t.client_timeouts, &p.timeouts),
    }
}

/// Builds the servers and the checks of one pool. `label` names the pool in messages and alerts.
pub(crate) fn build_pool(all: &Common<'_>, label: &str, name: &str, t: &TcpListener, p: &TcpPool, tls: &mut uniproxy_core::upstream::TlsBuilder, acls: &AclSet) -> Result<Built, String> {
    let names = all.names;
    let algo = Algo::try_from(&p.balance).map_err(|e| format!("balance {} is not available for tcp", e.0))?;
    let mut specs = Vec::new();
    // Where the servers of each backend start in `specs`: `use_server` names a backend.
    let mut starts = Vec::with_capacity(p.backends.len());
    let mut checks = ChecksBuilder::new(&p.health, &p.backend_tls, acls)?;
    checks.alert(alert_of(p.alerts.as_ref(), all.mail, label)?);
    // The statistics name of the pool: the state header names its servers by it.
    checks.backend(name);
    for b in &p.backends {
        let to_server = tls.server(b, &p.backend_tls)?;
        let introduction = Introduction::compile(b, &p.backend_tls, &p.server_socket, acls)?;
        let addrs = servers::of_backend(names, b)?;
        checks.add(b, addrs.len(), tls)?;
        starts.push(specs.len());
        specs.extend(addrs.into_iter().map(|a| ServerSpec::of(b, &p.server_socket, a, to_server.clone(), introduction.clone())));
    }
    let wanted: Vec<String> = specs.iter().map(ServerSpec::wanted_name).collect();
    // A pool's clients: `allbackups`, and the ramp of `minconn` servers from `fullconn` (or the
    // automatic value, from this listener's maxconn).
    let opts = PoolOptions {
        allbackups: p.allbackups,
        fullconn: Some(p.fullconn.unwrap_or_else(|| uniproxy_core::lb::auto_fullconn(u64::from(t.max_connections)))),
        hash: uniproxy_core::lb::hash_options(&p.hash),
    };
    let pool = Pool::with_options(specs, algo, opts);
    let id = own_pools(t).find(|r| std::ptr::eq(&r.pool, p)).map_or(t.ident.id, |r| r.ident.id);
    pool.is_of(uniproxy_core::lb::Origin { name: name.into(), id, is_http: false, listener: sockopts::listener(&t.listen, &t.listen_opts).ok().map(|(addr, _)| addr) });
    Ok(Built { pool, checks: checks.done(), starts, wanted, tuning: tuning_of(t, p) })
}

/// The servers of `p` that have `track`, as they are in `b`, which was built of it.
fn trackers_of(p: &TcpPool, b: &Built) -> Vec<Tracker> {
    let servers = b.pool.servers();
    let of = |(b_, first): (&uniproxy_config::model::Backend, &usize)| Some(Tracker { server: servers.get(*first)?.clone(), track: b_.track.clone()?, pool: b.pool.clone() });
    p.backends.iter().zip(&b.starts).filter_map(of).collect()
}

/// Builds a TCP listener with its pools and rules. Fails with the message of the first error.
pub(crate) fn build(all: &Common<'_>, t: &TcpListener, tls: Option<Handshake>, global: &Arc<uniproxy_core::gate::Global>) -> Result<Tcp, String> {
    warn_about_routes(t);
    let &Common { acls, stick, lookups, .. } = all;
    let mut tls_builder = uniproxy_core::upstream::TlsBuilder::new(all.dir.map(std::path::Path::to_path_buf));
    let default = build_pool(all, &format!("tcp {}", t.listen), &t.listen.to_string(), t, &t.pool, &mut tls_builder, acls)?;
    let mut built = vec![default];
    for r in own_pools(t) {
        let label = format!("tcp {}/{}", t.listen, r.name.as_deref().unwrap_or("-"));
        let name = format!("{}/{}", t.listen, r.name.as_deref().unwrap_or("-"));
        built.push(build_pool(all, &label, &name, t, &r.pool, &mut tls_builder, acls)?);
    }
    let wanted: Vec<String> = built.iter().flat_map(|b| b.wanted.iter().cloned()).collect();
    // The servers are known now: the stick lines and pins of each pool are compiled against its own.
    let servers: Vec<Arc<[Arc<uniproxy_core::lb::Server>]>> = built.iter().map(|b| b.pool.servers()).collect();
    let pools_of = std::iter::once(&t.pool).chain(own_pools(t).map(|r| &r.pool));
    let inputs: Vec<PoolInput<'_>> = pools_of
        .zip(built.iter().zip(&servers))
        .enumerate()
        .map(|(i, (p, (b, servers)))| {
            let sticks = (!p.stick.is_empty()).then(|| StickLines { lines: &p.stick, tables: &stick.tables, servers });
            let route = if i == 0 { None } else { own_pools(t).nth(i - 1) };
            PoolInput {
                name: route.and_then(|r| r.name.as_deref()),
                by_name: route.is_some_and(|r| r.by_name != ByName::No),
                tuning: if i == 0 { None } else { Some(b.tuning) },
                sticks,
                pins: pin_lines(p, &b.starts, servers),
                instead: instead_of(all.config, p),
            }
        })
        .collect();
    let attached: Vec<&str> = t.spoe.iter().map(|e| e.text.as_str()).collect();
    let rules = TcpRules::compile_pools_with_spoe(
        &t.acls,
        &t.tcp_request,
        &t.tcp_response,
        with_servers(acls, wanted),
        inputs,
        entries_of(t),
        Some((all.spoe, &attached)),
    )?;
    if let Some(rules) = &rules {
        check_resolvers(all.config, rules.resolvers_used())?;
    }
    let rules = rules.map(|r| r.with_lookups(lookups.clone()));
    let shared = listen(all.runtime, &t.listen, &t.listen_opts)?;
    let limits = uniproxy_core::gate::Frontend { max_connections: t.max_connections, max_per_second: t.max_connections_per_second.unwrap_or(0), tls: tls.is_some() };
    let gate = uniproxy_core::gate::Gate::of(format!("tcp:{}", shared.local_addr()), limits, global.clone());
    gate.attach(shared.close_handle());
    let trackers = std::iter::once(&t.pool).chain(own_pools(t).map(|r| &r.pool)).zip(&built).flat_map(|(p, b)| trackers_of(p, b)).collect();
    let mut built = built.into_iter();
    let default = built.next().ok_or("no default pool")?;
    let routes = own_pools(t)
        .zip(built)
        .map(|(r, b)| Route {
            name: r.name.clone().unwrap_or_default(),
            pool: b.pool,
            checks: b.checks,
            number: r.ident.id,
            guid: r.ident.guid.as_ref().map(|g| g.value.as_str().into()),
        })
        .collect();
    let tuning = default.tuning;
    // By the names that the pools have in the statistics.
    let state_files = std::iter::once((gate.name().to_owned(), &t.pool.server_state))
        .chain(own_pools(t).map(|r| (format!("{}/{}", gate.name(), r.name.as_deref().unwrap_or_default()), &r.pool.server_state)))
        .filter_map(|(name, state)| match state {
            uniproxy_config::model::PoolState::File(file) => Some((name, file.clone())),
            _ => None,
        })
        .collect();
    let names = &t.listen_opts.names;
    let socket = t.listen_opts.socket_stats.then(|| Arc::new(Socket::alone(gate.name(), names.name.as_deref(), names.id, shared.local_addr())));
    Ok(Tcp {
        name: t.name.clone(),
        trackers,
        socket,
        state_files,
        filters: uniproxy_config::filters::of_listener(all.config, t),
        number: t.ident.id,
        guid: t.ident.guid.as_ref().map(|g| g.value.as_str().into()),
        shared,
        pool: default.pool,
        checks: default.checks,
        routes,
        logging: t.logging,
        cfg: TcpProxyConfig {
            gate,
            connect_timeout: tuning.connect_timeout,
            queue_timeout: tuning.queue_timeout,
            patience: tuning.patience,
            retries: tuning.retries,
            abort_on_close: tuning.abort_on_close,
            accept_proxy: t.accept_proxy.clone(),
            tls,
            proxy_header_timeout: Duration::from_secs(5),
            rules: rules.map(Arc::new),
            stick: (!stick.tables.is_empty()).then(|| stick.clone()),
        },
    })
}

/// Tells, once at load, about a route whose condition reads the first bytes while the listener has
/// no `inspect-delay`: those bytes never come, so the condition never holds (HAProxy's advice for
/// `req.ssl_sni`).
pub(crate) fn warn_about_routes(t: &TcpListener) {
    let inspects = t.tcp_request.iter().chain(&t.tcp_response).any(|r| r.text.trim_start().starts_with("inspect-delay") || r.text.contains("inspect-delay"));
    if inspects {
        return;
    }
    for r in &t.routes {
        if let Some(c) = &r.cond
            && c.text.contains("req.")
        {
            note!("warning: {}:{}:{}: условие маршрута читает первые байты, а у tcp {} нет inspect-delay: они не придут, и условие не сработает", c.file, c.line, c.col, t.listen);
        }
    }
}

/// `--check`: the rules of a listener compile as they do at start, with the names of its servers
/// and without the servers themselves.
pub(crate) fn check_rules(
    config: &Config,
    names: &uniproxy_core::names::Names,
    acls: &AclSet,
    spoe: &uniproxy_rules::spoe::SpoeRegistry,
    t: &TcpListener,
    tables: &uniproxy_core::stick::Tables,
) -> Result<(), String> {
    let mut wanted = Vec::new();
    for p in std::iter::once(&t.pool).chain(own_pools(t).map(|r| &r.pool)) {
        for b in &p.backends {
            wanted.extend(servers::of_backend(names, b)?.into_iter().map(|addrs: Addrs| b.name.clone().unwrap_or(addrs.name)));
        }
    }
    let mut inputs = Vec::new();
    for (i, p) in std::iter::once(&t.pool).chain(own_pools(t).map(|r| &r.pool)).enumerate() {
        let sticks = (!p.stick.is_empty()).then(|| StickLines { lines: &p.stick, tables, servers: &[] });
        let route = if i == 0 { None } else { own_pools(t).nth(i - 1) };
        inputs.push(PoolInput {
            name: route.and_then(|r| r.name.as_deref()),
            by_name: route.is_some_and(|r| r.by_name != ByName::No),
            tuning: None,
            sticks,
            pins: None,
            instead: instead_of(config, p),
        });
    }
    let attached: Vec<&str> = t.spoe.iter().map(|e| e.text.as_str()).collect();
    TcpRules::compile_pools_with_spoe(
        &t.acls,
        &t.tcp_request,
        &t.tcp_response,
        with_servers(acls, wanted),
        inputs,
        entries_of(t),
        Some((spoe, &attached)),
    )?;
    Ok(())
}
