//! What the process serves: the sites over HTTP and HTTPS, TCP listeners, the admin endpoint and
//! the access log, built from the configuration and run on every event-loop thread.

use std::path::Path;
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use uniproxy_config::Config;
use uniproxy_config::model::{AccessLog, Action, Address, ListenOptions, MinTlsVersion, ProxyProtocol, TcpListener};
use uniproxy_core::health::{CheckParams, run_tcp_checks};
use uniproxy_core::lb::{Addrs, Algo, Pool, ServerSpec};
use uniproxy_core::names::{self, Names, Pace};
use uniproxy_core::tcp::{SendProxy, TcpProxyConfig, serve};
use uniproxy_http::{HttpOptions, HttpService, Worker, serve_admin, serve_http_with, serve_https_with};
use uniproxy_log::{LogHandle, LogOptions, Logger, Sink};
use uniproxy_rt::{self as rt, Runtime, SharedListener, ThreadCtx};

use crate::{certs, sockopts};

/// Everything the process serves. Building it opens every port and reads every key file;
/// [`Services::run_on`] then needs no privileges.
pub(crate) struct Services {
    http: Option<Http>,
    tcp: Vec<Tcp>,
    /// The admin endpoint, taken by the thread that serves it.
    admin: Mutex<Option<SharedListener>>,
    logs: ThreadLogs,
    /// Follows the addresses of the servers until dropped.
    _names: Names,
    /// Writes the access log until dropped.
    _logger: Option<Logger>,
}

/// One access-log handle per thread, each taken once.
type ThreadLogs = Vec<Mutex<Option<LogHandle>>>;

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
        let names = names(config);
        let http = if config.sites.is_empty() { None } else { Some(http(config, &names, runtime, threads, dir)?) };
        let tcp = config.tcp.iter().map(|t| tcp(t, &names, runtime, threads, dir.map(Path::to_path_buf))).collect::<Result<Vec<_>, _>>()?;
        for l in &tcp {
            eprintln!("uniproxy: tcp {} -> {} server(s), {threads} thread(s)", l.shared.local_addr(), l.pool.servers().len());
        }
        let logger = logger(config)?;
        let logs = (0..threads).map(|_| Mutex::new(logger.as_ref().map(Logger::handle))).collect();
        let admin = config.listen.admin.as_ref().map(|a| admin(a, &config.listen.admin_opts)).transpose()?;
        let of_sites = http.iter().flat_map(|h| h.svc.pools());
        for server in of_sites.chain(tcp.iter().map(|t| &t.pool)).flat_map(|p| p.servers()) {
            names.attach(server);
        }
        Ok(Services { http, tcp, _names: names, admin: Mutex::new(admin), logs, _logger: logger })
    }

    /// Starts this thread's share. Work that must happen once is done by thread 0.
    pub(crate) fn run_on(&self, ctx: &ThreadCtx) {
        let first = ctx.index == 0;
        if let Some(h) = &self.http {
            let log = self.logs[ctx.index].lock().unwrap().take();
            if first {
                for (pool, check) in h.svc.health_tasks() {
                    rt::spawn(run_tcp_checks(pool, check));
                }
                if let Some(a) = h.acme.lock().unwrap().take() {
                    rt::spawn(a.run());
                }
                if let Some(l) = self.admin.lock().unwrap().take() {
                    rt::spawn(serve_admin(l.local(&ThreadCtx { index: 0, threads: 1 }), h.svc.clone()));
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
        for l in &self.tcp {
            if first && let Some(check) = &l.health {
                rt::spawn(run_tcp_checks(l.pool.clone(), check.clone()));
            }
            rt::spawn(serve(l.shared.local(ctx), l.pool.picker(ctx.index), Rc::new(l.cfg.clone())));
        }
    }
}

/// Compiles the sites without opening anything: `--check` reports errors in ACLs and rules too.
pub(crate) fn check(config: &Config, dir: Option<&Path>) -> Result<(), String> {
    // Tells about names that are not found: a typo, or a server that is not there yet.
    let names = names(config);
    if config.sites.is_empty() {
        return Ok(());
    }
    let opts = HttpOptions { config_dir: dir.map(Path::to_path_buf), ..HttpOptions::default() };
    HttpService::build(config, opts, |a| resolve_backend(&names, a)).map(drop)
}

fn http(config: &Config, names: &Names, runtime: &Runtime, threads: usize, dir: Option<&Path>) -> Result<Http, String> {
    let opts = HttpOptions { threads, config_dir: dir.map(Path::to_path_buf), ..HttpOptions::default() };
    let mut svc = HttpService::build(config, opts, |a| resolve_backend(names, a))?;
    let (https, acme) = match https(config, runtime, dir.unwrap_or(Path::new(".")))? {
        Some((h, a)) => (Some(h), a),
        None => (None, None),
    };
    if let Some(a) = &acme {
        svc = svc.with_acme_challenges(a.challenges.clone());
    }
    if let Some(h) = &https {
        svc = svc.with_https(&h.hosts, h.shared.local_addr().port());
    }
    let shared = config.listen.http.as_ref().map(|a| listen(runtime, a, &config.listen.http_opts)).transpose()?;
    if let Some(s) = &shared {
        eprintln!("uniproxy: http {} -> {} site(s), {threads} thread(s)", s.local_addr(), config.sites.len());
    }
    let proxy_protocol = (config.listen.http_opts.proxy_protocol, config.listen.https_opts.proxy_protocol);
    Ok(Http { svc: Arc::new(svc), shared, proxy_protocol, https, acme: Mutex::new(acme) })
}

/// The access log: one background writer, one lock-free ring per event-loop thread. The writer
/// also sends every line to the syslog targets, so no proxy thread waits on the network.
fn logger(config: &Config) -> Result<Option<Logger>, String> {
    let targets = config.log.targets.iter().map(|t| t.text.as_str());
    let syslog = uniproxy_log::syslog_targets(&config.log.tag, targets).map_err(|e| format!("log.targets: {e}"))?;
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

fn admin(address: &Address, opts: &ListenOptions) -> Result<SharedListener, String> {
    // One thread serves it: a single socket.
    let shared = listen(&Runtime::new(1), address, opts)?;
    let addr = shared.local_addr();
    if !addr.ip().is_loopback() {
        eprintln!(
            "uniproxy: warning: the admin endpoint {addr} has no authentication and is not on a loopback \
             address; anyone who can reach it sees all statistics. Prefer 127.0.0.1 or an internal network."
        );
    }
    eprintln!("uniproxy: admin http://{addr}/metrics");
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
    health: Option<CheckParams>,
    cfg: TcpProxyConfig,
}

/// The names of all servers that are not given by address.
fn names(config: &Config) -> Names {
    let of_sites = config.sites.iter().flat_map(|s| &s.routes).filter_map(|r| match &r.action {
        Action::Proxy(p) => Some(&p.backends),
        Action::Redirect(_) => None,
    });
    let servers = of_sites.chain(config.tcp.iter().map(|t| &t.backends)).flatten();
    let names = servers.filter_map(|b| match &b.addr {
        Address::Name { host, port } => Some((host.clone(), *port)),
        _ => None,
    });
    let names: Vec<_> = names.collect();
    if let Some(dir) = &config.run.chroot
        && !names.is_empty()
        && !dir.join("etc/resolv.conf").exists()
    {
        eprintln!(
            "uniproxy: warning: servers that move will not be found: run.chroot leaves {} without etc/resolv.conf",
            dir.display()
        );
    }
    let names = Names::watch(names, Pace::default(), Arc::new(names::system));
    // Whoever is not found by then gets no requests until it is.
    names.settle(Duration::from_secs(5));
    names
}

fn resolve_backend(names: &Names, a: &Address) -> Result<Addrs, String> {
    match a {
        Address::Ip(sa) => Ok((*sa).into()),
        Address::Name { host, port } => Ok(names.addrs(host, *port)),
        Address::Any { port } => Err(format!("backend address needs a host: :{port}")),
        Address::Unix(p) => Err(format!(
            "unix-socket backends are not supported yet: {}",
            p.display()
        )),
    }
}

fn tcp(
    t: &TcpListener,
    names: &Names,
    rt: &Runtime,
    threads: usize,
    config_dir: Option<std::path::PathBuf>,
) -> Result<Tcp, String> {
    let base_dir = config_dir.clone();
    let mut tls_builder = uniproxy_core::upstream::TlsBuilder::new(config_dir);
    let algo = Algo::try_from(&t.balance)
        .map_err(|e| format!("balance {} is not available for tcp", e.0))?;
    let servers = t
        .backends
        .iter()
        .map(|b| {
            let addrs = resolve_backend(names, &b.addr)?;
            Ok(ServerSpec {
                weight: b.weight,
                backup: b.backup,
                max_connections: b.max_connections,
                tls: tls_builder.server(b, &t.backend_tls)?,
                http2: b.http2,
                slowstart: b.slowstart,
                ..ServerSpec::new(addrs)
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    let shared = listen(rt, &t.listen, &t.listen_opts)?;
    let send_proxy = match t.send_proxy {
        ProxyProtocol::Off => SendProxy::Off,
        ProxyProtocol::V1 => SendProxy::V1,
        ProxyProtocol::V2 => SendProxy::V2,
    };
    Ok(Tcp {
        shared,
        pool: Pool::with_limits(servers, algo),
        health: t.health.enabled.then(|| CheckParams::from(&t.health)),
        cfg: TcpProxyConfig {
            connect_timeout: t.timeouts.connect,
            queue_timeout: t.timeouts.queue,
            idle_timeout: t.timeouts.idle,
            retries: t.retries,
            accept_proxy: t.accept_proxy,
            send_proxy,
            max_connections: t.max_connections.div_ceil(threads as u32),
            proxy_header_timeout: Duration::from_secs(5),
            rules: uniproxy_core::tcp_rules::TcpRules::compile(&t.acls, &t.tcp_request, base_dir)?
                .map(Arc::new),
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
    const ALPN: &[&[u8]] = &[b"h2", b"http/1.1"];
    let versions = match config.tls.min_version {
        MinTlsVersion::Tls12 => uniproxy_tls::TLS_1_2_AND_UP,
        MinTlsVersion::Tls13 => uniproxy_tls::TLS_1_3_ONLY,
    };
    let default = uniproxy_tls::server_config_with(c.resolver.clone(), ALPN, versions)
        .map_err(|e| format!("tls: {e}"))?;
    let mut tls = uniproxy_http::TlsConfigs::new(default);
    // Mutual TLS per site: its own config, chosen by SNI after the ClientHello.
    for site in &config.sites {
        let Some(ca) = &site.client_auth else {
            continue;
        };
        let path = if ca.ca.is_relative() {
            base.join(&ca.ca)
        } else {
            ca.ca.clone()
        };
        let pem = std::fs::read(&path)
            .map_err(|e| format!("site {}: client_auth.ca {}: {e}", site.host, path.display()))?;
        let cfg =
            uniproxy_tls::server_config_client_auth(c.resolver.clone(), ALPN, &pem, ca.required, versions)
                .map_err(|e| format!("site {}: client_auth: {e}", site.host))?;
        tls.add(&site.host, cfg);
    }
    // `https: off` leaves no site with a certificate, so there is an address here.
    let Some(address) = &config.listen.https else { return Ok(None) };
    let shared = listen(runtime, address, &config.listen.https_opts)?;
    eprintln!("uniproxy: https {}", shared.local_addr());
    Ok(Some((Https { shared, tls: Arc::new(tls), hosts: c.hosts }, c.acme)))
}

