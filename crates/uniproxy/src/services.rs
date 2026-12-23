//! What the process serves: the sites over HTTP and HTTPS, TCP listeners, the admin endpoint and
//! the access log, built from the configuration and run on every event-loop thread.

use std::path::Path;
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use uniproxy_addr::Addr;
use uniproxy_acl::cond::AclSet;
use uniproxy_admin::Admin;
use uniproxy_config::Config;
use uniproxy_config::model::{AccessLog, Address, ListenOptions, TcpListener, TcpLogging};
use uniproxy_core::gate::{Gate, Global};
use uniproxy_core::health::{Checks, ChecksBuilder, run_checks};
use uniproxy_core::lb::{Addrs, Algo, Pool, ServerSpec};
use uniproxy_core::meter::{Listener, Meters};
use uniproxy_core::names::Names;
use uniproxy_core::tcp_rules::TcpRules;
use uniproxy_core::tcp::{TcpProxyConfig, serve};
use uniproxy_http::{HttpOptions, HttpService, Worker, serve_http_with, serve_https_with};
use uniproxy_log::{LogHandle, LogOptions, Logger, Sink};
use uniproxy_rt::{self as rt, Runtime, SharedListener, ThreadCtx};

use crate::tcp_log::{self, TcpFormat};
use crate::{certs, servers, sockopts};
use uniproxy_rt::note;

/// The admin endpoint until its thread takes it: listener, state, and the TLS configuration if any.
type AdminSlot = (SharedListener, Admin, Option<Arc<uniproxy_tls::ServerConfig>>);

/// How long a client of the admin endpoint may take for its TLS handshake: as the head timeout
/// of the sites.
const ADMIN_HANDSHAKE: std::time::Duration = std::time::Duration::from_secs(10);

/// Everything the process serves. Building it opens every port and reads every key file;
/// [`Services::run_on`] then needs no privileges.
pub(crate) struct Services {
    /// The limits that all frontends share.
    pub(crate) global: Arc<Global>,
    http: Option<Http>,
    tcp: Vec<Tcp>,
    /// Counts what the listeners in `tcp` do.
    meters: Meters,
    /// The admin endpoint, taken by the thread that serves it.
    admin: Mutex<Option<AdminSlot>>,
    logs: ThreadLogs,
    tcp_logs: TcpLogs,
    /// Follows the addresses of the servers until dropped.
    _names: Names,
    /// Writes the access log until dropped.
    _logger: Option<Logger>,
}

/// One access-log handle per thread, each taken once.
type ThreadLogs = Vec<Mutex<Option<LogHandle>>>;

/// The access log of the TCP listeners: what it looks like, and the handles.
struct TcpLogs {
    format: Arc<TcpFormat>,
    separate_errors: bool,
    handles: ThreadLogs,
}

struct Http {
    svc: Arc<HttpService>,
    /// `None`: `listen.http: off`.
    shared: Option<SharedListener>,
    /// Clients send a PROXY header first: over HTTP, over HTTPS.
    proxy_protocol: (bool, bool),
    https: Option<Https>,
    /// Gets and renews certificates; runs on one thread.
    acme: Mutex<Option<certs::Acme>>,
}

impl Services {
    pub(crate) fn build(config: &Config, runtime: &Runtime, threads: usize, dir: Option<&Path>) -> Result<Services, String> {
        let names = servers::names(config)?;
        let acls = acls(dir);
        let http = if config.sites.is_empty() { None } else { Some(http(config, &names, runtime, threads, dir, &acls)?) };
        // The sites and the listeners share the limits of the process.
        let global = http.as_ref().map_or_else(|| Global::new(config.limits.max_connections), |h| h.svc.global());
        let tcp = config
            .tcp
            .iter()
            .map(|t| tcp(t, &names, runtime, dir.map(Path::to_path_buf), &acls, &global))
            .collect::<Result<Vec<_>, _>>()?;
        unread_lists(&acls)?;
        for l in &tcp {
            note!("tcp {} -> {} server(s), {threads} thread(s)", l.shared.local_addr(), l.pool.servers().len());
        }
        let logger = logger(config)?;
        let handles = |used: bool| (0..threads).map(|_| Mutex::new(logger.as_ref().filter(|_| used).map(Logger::handle))).collect();
        let logs = handles(http.is_some());
        let tcp_logs = TcpLogs {
            format: Arc::new(TcpFormat::compile(&config.log.tcp_format, &acls)?),
            separate_errors: config.log.separate_errors,
            handles: handles(tcp.iter().any(|t| t.logging.on)),
        };
        let meters = Meters::new(tcp.iter().map(Tcp::listener).collect(), threads)?;
        let admin = match &config.listen.admin {
            Some(address) => {
                let shared = admin_listener(address, &config.listen.admin_opts)?;
                let tls = match &config.listen.admin_tls {
                    Some(t) => Some(certs::admin_tls(t, &listener_params(&config.tls))?),
                    None => None,
                };
                if tls.is_none() && config.api.token.is_some() && !shared.local_addr().is_local() {
                    note!(
                        "warning: api.token is set and listen.admin {} is not on loopback without tls: the token \
                         and the commands go in the clear. Add listen.admin: {{address, tls: {{cert, key}}}}.",
                        shared.local_addr()
                    );
                }
                let listen = shared.local_addr().to_string();
                let admin = Admin { listen, ..admin(config, http.as_ref(), &meters, &names, &acls, threads, global.clone()) };
                Some((shared, admin, tls))
            }
            None => None,
        };
        let of_sites = http.iter().flat_map(|h| h.svc.pools());
        for server in of_sites.chain(tcp.iter().map(|t| &t.pool)).flat_map(|p| p.servers()) {
            names.attach(server);
        }
        Ok(Services { global, http, tcp, meters, _names: names, admin: Mutex::new(admin), logs, tcp_logs, _logger: logger })
    }

    /// Starts this thread's share. Work that must happen once is done by thread 0.
    pub(crate) fn run_on(&self, ctx: &ThreadCtx) {
        let first = ctx.index == 0;
        if let Some(h) = &self.http {
            let log = self.logs[ctx.index].lock().unwrap().take();
            if first {
                for (pool, checks) in h.svc.health_tasks() {
                    rt::spawn(run_checks(pool, checks));
                }
                if let Some(a) = h.acme.lock().unwrap().take() {
                    rt::spawn(a.run());
                }
            }
            let worker = Rc::new(Worker::new(h.svc.clone(), ctx.index, log));
            rt::spawn(worker.clone().sweep());
            if let Some(s) = &h.https {
                rt::spawn(serve_https_with(s.shared.local(ctx), worker.clone(), s.tls.clone(), h.proxy_protocol.1));
            }
            if let Some(shared) = &h.shared {
                rt::spawn(serve_http_with(shared.local(ctx), worker, h.proxy_protocol.0));
            }
        }
        if first && let Some((l, admin, tls)) = self.admin.lock().unwrap().take() {
            let accept = l.local(&ThreadCtx { index: 0, threads: 1 });
            match tls {
                None => rt::spawn(uniproxy_admin::serve(accept, admin, |tcp| async move { Some(tcp) })),
                Some(cfg) => rt::spawn(uniproxy_admin::serve(accept, admin, move |tcp| {
                    let cfg = cfg.clone();
                    async move { uniproxy_tls::TlsStream::accept(tcp, cfg, ADMIN_HANDSHAKE).await.ok() }
                })),
            };
        }
        let tcp_log = self.tcp_logs.handles[ctx.index].lock().unwrap().take().map(Rc::new);
        for (l, meter) in self.tcp.iter().zip(self.meters.of_thread(ctx.index)) {
            if first {
                rt::spawn(run_checks(l.pool.clone(), l.checks.clone()));
            }
            let journal = tcp_log.as_ref().filter(|_| l.logging.on).map(|log| {
                let told = tcp_log::Listener {
                    name: l.name(),
                    pool: l.pool.clone(),
                    gate: l.cfg.gate.clone(),
                    meter: meter.clone(),
                    logging: l.logging,
                    separate_errors: self.tcp_logs.separate_errors,
                };
                tcp_log::journal(told, self.tcp_logs.format.clone(), log.clone())
            });
            rt::spawn(serve(l.shared.local(ctx), l.pool.picker(ctx.index), Rc::new(l.cfg.clone()), meter, journal));
        }
    }
}

/// Compiles the sites without opening anything: `--check` reports errors in ACLs and rules too.
pub(crate) fn check(config: &Config, dir: Option<&Path>) -> Result<(), String> {
    // Tells about names that are not found: a typo, or a server that is not there yet.
    let names = servers::names(config)?;
    let acls = acls(dir);
    for t in &config.tcp {
        let mut servers = Vec::new();
        for b in &t.backends {
            let named = |addrs: Addrs| b.name.clone().unwrap_or(addrs.name);
            servers.extend(servers::of_backend(&names, b)?.into_iter().map(named));
        }
        TcpRules::compile(&t.acls, &t.tcp_request, with_servers(&acls, servers))?;
    }
    TcpFormat::compile(&config.log.tcp_format, &acls)?;
    if config.sites.is_empty() {
        return unread_lists(&acls);
    }
    let opts = HttpOptions { config_dir: dir.map(Path::to_path_buf), lists: acls.lists().clone(), ..HttpOptions::default() };
    HttpService::build_with(config, opts, &|b| servers::of_backend(&names, b))?;
    unread_lists(&acls)
}

/// A rule that changes a list which nothing reads does nothing: the name is misspelt.
fn unread_lists(acls: &AclSet) -> Result<(), String> {
    let names = acls.lists().unread();
    if names.is_empty() {
        return Ok(());
    }
    Err(format!("rules change lists that no ACL (-f) and no map reads: {}", names.join(", ")))
}

/// The rules of a TCP listener can name its servers, and nothing else.
fn with_servers(acls: &AclSet, servers: impl IntoIterator<Item = String>) -> AclSet {
    let servers = uniproxy_core::lb::names(servers).into_iter().collect();
    let backends = std::collections::HashMap::from([(String::new(), servers)]);
    acls.clone().with_names(uniproxy_acl::names::Names { backends, ..Default::default() })
}

/// What the ACLs of all listeners share: a file or a map that several use is one list.
fn acls(dir: Option<&Path>) -> AclSet {
    match dir {
        Some(d) => AclSet::new().with_base_dir(d),
        None => AclSet::new(),
    }
}

fn http(config: &Config, names: &Names, runtime: &Runtime, threads: usize, dir: Option<&Path>, acls: &AclSet) -> Result<Http, String> {
    let lists = acls.lists().clone();
    let opts = HttpOptions { threads, config_dir: dir.map(Path::to_path_buf), lists, ..HttpOptions::default() };
    let mut svc = HttpService::build_with(config, opts, &|b| servers::of_backend(names, b))?;
    let (https, acme) = match https(config, runtime, dir.unwrap_or(Path::new(".")))? {
        Some((h, a)) => (Some(h), a),
        None => (None, None),
    };
    if let Some(a) = &acme {
        svc = svc.with_acme_challenges(a.challenges.clone());
    }
    if let Some(h) = &https {
        svc = svc.with_https(&h.hosts, h.shared.local_addr().port().unwrap_or(443));
    }
    let shared = config.listen.http.as_ref().map(|a| listen(runtime, a, &config.listen.http_opts)).transpose()?;
    if let Some(s) = &shared {
        note!("http {} -> {} site(s), {threads} thread(s)", s.local_addr(), config.sites.len());
    }
    let proxy_protocol = (config.listen.http_opts.proxy_protocol, config.listen.https_opts.proxy_protocol);
    Ok(Http { svc: Arc::new(svc), shared, proxy_protocol, https, acme: Mutex::new(acme) })
}

/// The access log: one background writer, one lock-free ring per event-loop thread. The writer
/// also sends every line to the syslog targets, so no proxy thread waits on the network.
fn logger(config: &Config) -> Result<Option<Logger>, String> {
    let targets = config.log.targets.iter().map(|t| t.text.as_str());
    let hostname = config.run.node.clone().or_else(uniproxy_log::system_hostname);
    let syslog = uniproxy_log::syslog_targets_as(&config.log.tag, hostname, targets).map_err(|e| format!("log.targets: {e}"))?;
    let sink = match &config.log.access {
        AccessLog::Stdout => Sink::Stdout,
        AccessLog::Stderr => Sink::Stderr,
        AccessLog::File(p) => Sink::File(p.clone()),
        // The lines still go to the syslog targets.
        AccessLog::Off if !syslog.is_empty() => Sink::Discard,
        AccessLog::Off => return Ok(None),
    };
    Ok(Some(Logger::start_with_syslog(sink, LogOptions::default(), syslog)))
}

/// What the admin endpoint shows: the sites, if there are any, and the TCP listeners.
fn admin(config: &Config, http: Option<&Http>, meters: &Meters, names: &Names, acls: &AclSet, threads: usize, global: Arc<Global>) -> Admin {
    // Without HTTPS there are no certificates; the commands for them still answer.
    let certs = http.and_then(|h| h.https.as_ref()).map_or_else(|| Arc::new(uniproxy_tls::ServedCerts::empty()), |h| h.certs.clone());
    let mut proxies: Vec<_> = http.iter().map(|h| h.svc.overview()).collect();
    if !config.tcp.is_empty() {
        proxies.push(meters.overview().clone());
    }
    let (tables, tables_epoch) = match http {
        Some(h) => h.svc.stick_tables(),
        None => (Arc::default(), Instant::now()),
    };
    Admin {
        proxies,
        tables,
        tables_epoch,
        lists: acls.lists().clone(),
        certs,
        resolvers: names.resolvers().to_vec(),
        token: config.api.token.clone(),
        threads,
        global,
        listen: String::new(),
        started: Instant::now(),
        node: config.run.node.clone().or_else(uniproxy_log::system_hostname).unwrap_or_else(|| "uniproxy".to_string()),
        description: config.run.description.clone(),
    }
}

fn admin_listener(address: &Address, opts: &ListenOptions) -> Result<SharedListener, String> {
    // One thread serves it: a single socket.
    let shared = listen(&Runtime::new(1), address, opts)?;
    let addr = shared.local_addr();
    if !addr.is_local() {
        note!(
            "warning: the admin endpoint {addr} has no authentication and is not on a loopback \
             address; anyone who can reach it sees all statistics. Prefer 127.0.0.1 or an internal network."
        );
    }
    match addr {
        Addr::Ip(addr) => note!("admin http://{addr}/metrics"),
        Addr::Unix(addr) => note!("admin {addr} (HTTP: /metrics)"),
    }
    Ok(shared)
}

/// Opens a listener, or takes over the one the master opened.
fn listen(runtime: &Runtime, address: &Address, opts: &ListenOptions) -> Result<SharedListener, String> {
    let (addr, sock) = sockopts::listener(address, opts)?;
    runtime.listen_with(addr, &sock, sockopts::accepted_opts(opts)).map_err(|e| sockopts::listen_error(addr, &e))
}

/// One TCP listener, resolved and ready to run on every thread.
pub(crate) struct Tcp {
    shared: SharedListener,
    pool: Arc<Pool>,
    checks: Checks,
    cfg: TcpProxyConfig,
    logging: TcpLogging,
}

impl Tcp {
    fn name(&self) -> String {
        format!("tcp:{}", self.shared.local_addr())
    }

    /// What the statistics show of it.
    fn listener(&self) -> Listener {
        Listener {
            name: self.name(),
            pool: self.pool.clone(),
            gate: self.cfg.gate.clone(),
            check: self.checks.layer(),
        }
    }
}

fn tcp(
    t: &TcpListener,
    names: &Names,
    rt: &Runtime,
    config_dir: Option<std::path::PathBuf>,
    acls: &AclSet,
    global: &Arc<Global>,
) -> Result<Tcp, String> {
    let mut tls_builder = uniproxy_core::upstream::TlsBuilder::new(config_dir);
    let algo = Algo::try_from(&t.balance)
        .map_err(|e| format!("balance {} is not available for tcp", e.0))?;
    let mut specs = Vec::new();
    let mut checks = ChecksBuilder::new(&t.health, &t.backend_tls);
    for b in &t.backends {
        let tls = tls_builder.server(b, &t.backend_tls)?;
        let addrs = servers::of_backend(names, b)?;
        checks.add(b, addrs.len(), &mut tls_builder)?;
        specs.extend(addrs.into_iter().map(|a| ServerSpec::of(b, a, tls.clone())));
    }
    let rules = TcpRules::compile(&t.acls, &t.tcp_request, with_servers(acls, specs.iter().map(ServerSpec::wanted_name)))?;
    let shared = listen(rt, &t.listen, &t.listen_opts)?;
    let gate = Gate::new(format!("tcp:{}", shared.local_addr()), t.max_connections, global.clone());
    Ok(Tcp {
        shared,
        pool: Pool::with_limits(specs, algo),
        checks: checks.done(),
        logging: t.logging,
        cfg: TcpProxyConfig {
            gate,
            connect_timeout: t.timeouts.connect,
            queue_timeout: t.timeouts.queue,
            idle_timeout: t.timeouts.idle,
            retries: t.retries,
            accept_proxy: t.accept_proxy,
            proxy_header_timeout: Duration::from_secs(5),
            rules: rules.map(Arc::new),
            server_opts: sockopts::server_opts(t),
        },
    })
}

/// The HTTPS side of the sites.
struct Https {
    shared: SharedListener,
    tls: Arc<uniproxy_http::TlsConfigs>,
    /// Hosts served over HTTPS.
    hosts: Vec<String>,
    /// The certificates behind `tls`, changed at run time by the admin endpoint.
    certs: Arc<uniproxy_tls::ServedCerts>,
}

/// The listener's TLS settings from the top-level `tls` block.
fn listener_params(t: &uniproxy_config::model::GlobalTls) -> uniproxy_tls::TlsParams {
    uniproxy_tls::TlsParams {
        min: t.min_version,
        max: t.max_version,
        cipher_suites: t.cipher_suites.clone(),
        curves: t.curves.clone(),
        tickets: t.tickets,
    }
}

/// Reads a file named in the configuration; a relative path is relative to the config file.
fn read_config_file(base: &std::path::Path, path: &std::path::Path, what: &str) -> Result<Vec<u8>, String> {
    let full = if path.is_relative() { base.join(path) } else { path.to_path_buf() };
    std::fs::read(&full).map_err(|e| format!("{what} {}: {e}", full.display()))
}

/// HTTPS listener and certificates (files and ACME). `None` when no site wants HTTPS.
fn https(
    config: &uniproxy_config::Config,
    runtime: &Runtime,
    base: &std::path::Path,
) -> Result<Option<(Https, Option<certs::Acme>)>, String> {
    let Some(c) = certs::load(config)? else {
        return Ok(None);
    };
    // `limits.http2.enabled: false` takes `h2` out of ALPN, as HAProxy's tune.h2.fe.enabled does.
    const ALPN: &[&[u8]] = &[b"h2", b"http/1.1"];
    const ALPN_HTTP1: &[&[u8]] = &[b"http/1.1"];
    let alpn = if config.limits.http2.enabled { ALPN } else { ALPN_HTTP1 };
    let params = listener_params(&config.tls);
    let default = uniproxy_tls::server_config_params(c.resolver.clone(), alpn, &params, None)
        .map_err(|e| format!("tls: {e}"))?;
    let mut tls = uniproxy_http::TlsConfigs::new(default);
    // Mutual TLS per site: its own config, chosen by SNI after the ClientHello. The files are
    // read here, so a reload (a new worker) reads them again, as it does the certificates.
    for site in &config.sites {
        let Some(ca) = &site.client_auth else {
            continue;
        };
        let pem = read_config_file(base, &ca.ca, &format!("site {}: client_auth.ca", site.host))?;
        let crl = match &ca.crl {
            Some(path) => Some(read_config_file(base, path, &format!("site {}: client_auth.crl", site.host))?),
            None => None,
        };
        let client = uniproxy_tls::ClientAuthPem { ca_pem: &pem, required: ca.required, crl_pem: crl.as_deref() };
        let cfg = uniproxy_tls::server_config_params(c.resolver.clone(), alpn, &params, Some(client))
            .map_err(|e| format!("site {}: client_auth: {e}", site.host))?;
        tls.add(&site.host, cfg);
    }
    // `https: off` leaves no site with a certificate, so there is an address here.
    let Some(address) = &config.listen.https else { return Ok(None) };
    let shared = listen(runtime, address, &config.listen.https_opts)?;
    note!("https {}", shared.local_addr());
    Ok(Some((Https { shared, tls: Arc::new(tls), hosts: c.hosts, certs: c.served }, c.acme)))
}

