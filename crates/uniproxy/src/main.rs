//! `uniproxy` — the proxy binary.
//!
//! ```text
//! uniproxy -c <config.yaml> [--check] [--threads N]
//! ```

#![forbid(unsafe_code)]

use std::net::{SocketAddr, ToSocketAddrs};
use std::process::ExitCode;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use uniproxy_config::model::{Address, ProxyProtocol, TcpListener};
use uniproxy_core::health::{CheckParams, run_tcp_checks};
use uniproxy_core::lb::{Algo, Pool};
use uniproxy_core::tcp::{SendProxy, TcpProxyConfig, serve};
use std::sync::Mutex;

use uniproxy_config::model::{AccessLog, TlsMode};
use uniproxy_log::{LogHandle, LogOptions, Logger, Sink};
use uniproxy_http::{HttpOptions, HttpService, Worker, serve_admin, serve_http, serve_https};
use uniproxy_rt::{self as rt, Runtime, SharedListener};

const USAGE: &str = "usage: uniproxy -c <config.yaml> [--check] [--threads N]";

struct Args {
    config: String,
    check: bool,
    threads: usize,
}

fn parse_args() -> Result<Args, String> {
    let mut config = None;
    let mut check = false;
    let mut threads = std::thread::available_parallelism().map_or(1, |n| n.get());
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "-c" | "--config" => config = Some(it.next().ok_or("-c needs a file")?),
            "--check" => check = true,
            "--threads" => {
                let v = it.next().ok_or("--threads needs a number")?;
                threads = v.parse().ok().filter(|&n| n > 0).ok_or(format!("bad --threads value: {v}"))?;
            }
            "-h" | "--help" => return Err(USAGE.into()),
            other => return Err(format!("unknown argument: {other}\n{USAGE}")),
        }
    }
    Ok(Args { config: config.ok_or(USAGE)?, check, threads })
}

/// One TCP listener, resolved and ready to run on every thread.
struct Listener {
    shared: SharedListener,
    pool: Arc<Pool>,
    health: Option<CheckParams>,
    cfg: TcpProxyConfig,
}

fn resolve_backend(a: &Address) -> Result<SocketAddr, String> {
    match a {
        Address::Ip(sa) => Ok(*sa),
        Address::Name { host, port } => (host.as_str(), *port)
            .to_socket_addrs()
            .map_err(|e| format!("cannot resolve backend {host}:{port}: {e}"))?
            .next()
            .ok_or_else(|| format!("cannot resolve backend {host}:{port}: no addresses")),
        Address::Any { port } => Err(format!("backend address needs a host: :{port}")),
        Address::Unix(p) => Err(format!("unix-socket backends are not supported yet: {}", p.display())),
    }
}

fn listen_addr(a: &Address) -> Result<SocketAddr, String> {
    match a {
        // IPv4 any-address for now; dual-stack listeners come with the HTTP stage.
        Address::Any { port } => Ok(SocketAddr::from(([0, 0, 0, 0], *port))),
        Address::Ip(sa) => Ok(*sa),
        Address::Name { host, port } => Err(format!("listen address must be an IP, not a name: {host}:{port}")),
        Address::Unix(p) => Err(format!("unix-socket listeners are not supported yet: {}", p.display())),
    }
}

fn build(t: &TcpListener, rt: &Runtime, threads: usize) -> Result<Listener, String> {
    let algo = Algo::try_from(&t.balance).map_err(|e| format!("balance {} is not available for tcp", e.0))?;
    let servers = t
        .backends
        .iter()
        .map(|b| Ok((resolve_backend(&b.addr)?, b.weight, b.backup)))
        .collect::<Result<Vec<_>, String>>()?;
    let addr = listen_addr(&t.listen)?;
    let shared = rt.listen(addr).map_err(|e| format!("cannot listen on {addr}: {e}"))?;
    let send_proxy = match t.send_proxy {
        ProxyProtocol::Off => SendProxy::Off,
        ProxyProtocol::V1 => SendProxy::V1,
        ProxyProtocol::V2 => SendProxy::V2,
    };
    Ok(Listener {
        shared,
        pool: Pool::new(servers, algo),
        health: t.health.enabled.then(|| CheckParams::from(&t.health)),
        cfg: TcpProxyConfig {
            connect_timeout: t.timeouts.connect,
            idle_timeout: t.timeouts.idle,
            retries: t.retries,
            accept_proxy: t.accept_proxy,
            send_proxy,
            max_connections: t.max_connections.div_ceil(threads as u32),
            proxy_header_timeout: Duration::from_secs(5),
        },
    })
}

/// HTTPS listener for sites with certificate files. Sites in `tls: auto` mode get
/// certificates once the ACME client is wired in; until then they are served over HTTP
/// only, with a warning.
fn https_listener(
    config: &uniproxy_config::Config,
    runtime: &Runtime,
) -> Result<Option<(SharedListener, Arc<uniproxy_tls::ServerConfig>)>, String> {
    let mut store = uniproxy_tls::CertStore::new();
    let mut any = false;
    for site in &config.sites {
        match &site.tls {
            TlsMode::Manual { cert, key } => {
                let c = std::fs::read(cert).map_err(|e| format!("{}: {e}", cert.display()))?;
                let k = std::fs::read(key).map_err(|e| format!("{}: {e}", key.display()))?;
                store.add_pem(&c, &k).map_err(|e| format!("site {}: certificate: {e}", site.host))?;
                any = true;
            }
            TlsMode::Auto => eprintln!(
                "uniproxy: warning: site {}: automatic HTTPS (ACME) is not wired in yet; serving HTTP only",
                site.host
            ),
            TlsMode::Off => {}
        }
    }
    if !any {
        return Ok(None);
    }
    let tls = uniproxy_tls::server_config(Arc::new(store), &[b"http/1.1"]).map_err(|e| format!("tls: {e}"))?;
    let addr = listen_addr(&config.listen.https)?;
    let shared = runtime.listen(addr).map_err(|e| format!("cannot listen on {addr}: {e}"))?;
    eprintln!("uniproxy: https {}", shared.local_addr());
    Ok(Some((shared, tls)))
}

fn run() -> Result<(), String> {
    let args = parse_args()?;
    let src = std::fs::read_to_string(&args.config).map_err(|e| format!("{}: {e}", args.config))?;
    let config = uniproxy_config::from_yaml(&src, &args.config).map_err(|errs| {
        errs.iter().map(|e| e.to_string()).collect::<Vec<_>>().join("\n")
    })?;
    if args.check {
        println!("Configuration is valid");
        return Ok(());
    }
    if config.tcp.is_empty() && config.sites.is_empty() {
        return Err("nothing to run: no sites and no tcp listeners".into());
    }

    let runtime = Runtime::new(args.threads);
    let http = if config.sites.is_empty() {
        None
    } else {
        let opts = HttpOptions { threads: args.threads, ..HttpOptions::default() };
        let svc = HttpService::build(&config, opts, resolve_backend)?;
        let addr = listen_addr(&config.listen.http)?;
        let shared = runtime.listen(addr).map_err(|e| format!("cannot listen on {addr}: {e}"))?;
        eprintln!(
            "uniproxy: http {} -> {} site(s), {} thread(s)",
            shared.local_addr(),
            config.sites.len(),
            args.threads
        );
        Some((Arc::new(svc), shared, https_listener(&config, &runtime)?))
    };
    let listeners = config
        .tcp
        .iter()
        .map(|t| build(t, &runtime, args.threads))
        .collect::<Result<Vec<_>, String>>()?;
    for l in &listeners {
        eprintln!(
            "uniproxy: tcp {} -> {} server(s), {} thread(s)",
            l.shared.local_addr(),
            l.pool.servers().len(),
            args.threads
        );
    }
    // Access log: one background writer, one lock-free ring per event-loop thread.
    let logger = match &config.log.access {
        AccessLog::Off => None,
        AccessLog::Stdout => Some(Logger::start(Sink::Stdout, LogOptions::default())),
        AccessLog::Stderr => Some(Logger::start(Sink::Stderr, LogOptions::default())),
        AccessLog::File(p) => Some(Logger::start(Sink::File(p.clone()), LogOptions::default())),
    };
    let log_handles: Arc<Vec<Mutex<Option<LogHandle>>>> = Arc::new(
        (0..args.threads).map(|_| Mutex::new(logger.as_ref().map(Logger::handle))).collect(),
    );
    let admin = config.listen.admin.as_ref().map(listen_addr).transpose()?;
    let listeners = Arc::new(listeners);
    let http = Arc::new(http);
    runtime
        .run(move |ctx| {
            let listeners = listeners.clone();
            let http = http.clone();
            let log = log_handles[ctx.index].lock().unwrap().take();
            async move {
                if let Some((svc, shared, https)) = http.as_ref() {
                    if ctx.index == 0 {
                        for (pool, h) in svc.health_tasks() {
                            rt::spawn(run_tcp_checks(pool, h));
                        }
                        if let Some(addr) = admin {
                            match rt::TcpListener::bind(addr) {
                                Ok(l) => {
                                    eprintln!("uniproxy: admin http://{addr}/metrics");
                                    rt::spawn(serve_admin(l, svc.clone()));
                                }
                                Err(e) => eprintln!("uniproxy: admin listener {addr}: {e}"),
                            }
                        }
                    }
                    let worker = Rc::new(Worker::new(svc.clone(), ctx.index, log));
                    if let Some((tls_shared, tls)) = https {
                        rt::spawn(serve_https(tls_shared.local(&ctx), worker.clone(), tls.clone()));
                    }
                    rt::spawn(serve_http(shared.local(&ctx), worker));
                }
                for l in listeners.iter() {
                    if ctx.index == 0
                        && let Some(h) = &l.health
                    {
                        rt::spawn(run_tcp_checks(l.pool.clone(), h.clone()));
                    }
                    let accept = l.shared.local(&ctx);
                    rt::spawn(serve(accept, l.pool.picker(ctx.index), Rc::new(l.cfg.clone())));
                }
                std::future::pending::<()>().await;
            }
        })
        .map_err(|e| format!("runtime: {e}"))
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
