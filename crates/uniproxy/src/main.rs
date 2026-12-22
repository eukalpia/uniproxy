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

use std::sync::{Mutex, OnceLock};
use uniproxy_config::model::{Address, CpuMap, MinTlsVersion, ProxyProtocol, TcpListener};
use uniproxy_core::health::{CheckParams, run_tcp_checks};
use uniproxy_core::lb::{Algo, Pool};
use uniproxy_core::tcp::{SendProxy, TcpProxyConfig, serve};

use uniproxy_config::model::AccessLog;
use uniproxy_http::{HttpOptions, HttpService, Worker, serve_admin, serve_http_with, serve_https_with};
use uniproxy_log::{LogHandle, LogOptions, Logger, Sink};
use uniproxy_rt::{self as rt, Runtime, SharedListener};

mod certs;
mod sockopts;
mod supervisor;

const USAGE: &str = "usage: uniproxy -c <config.yaml> [--check] [--threads N]";

/// The pid file this process wrote (`run.pidfile`); [`remove_pidfile`] deletes it at exit.
static PIDFILE: OnceLock<std::path::PathBuf> = OnceLock::new();

/// Grace period of graceful shutdown (`run.hard_stop_after`), set once the configuration is read.
static HARD_STOP: OnceLock<Duration> = OnceLock::new();

/// Writes this process's pid to `path` (overwriting it) and remembers the file for removal.
fn write_pidfile(path: &std::path::Path) -> Result<(), String> {
    std::fs::write(path, format!("{}\n", std::process::id()))
        .map_err(|e| format!("run.pidfile {}: {e}", path.display()))?;
    let _ = PIDFILE.set(path.to_path_buf());
    Ok(())
}

/// Removes the pid file this process wrote, if any. Also called before a forced exit, which
/// skips destructors.
fn remove_pidfile() {
    if let Some(p) = PIDFILE.get() {
        let _ = std::fs::remove_file(p);
    }
}

struct Args {
    config: String,
    check: bool,
    threads: usize,
    /// Run a single process (no master): for containers whose runtime restarts it, or debugging.
    no_supervisor: bool,
}

fn parse_args() -> Result<Args, String> {
    let mut config = None;
    let mut check = false;
    let mut no_supervisor = false;
    let mut threads = std::thread::available_parallelism().map_or(1, |n| n.get());
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "-c" | "--config" => config = Some(it.next().ok_or("-c needs a file")?),
            "--check" => check = true,
            "--no-supervisor" => no_supervisor = true,
            "--threads" => {
                let v = it.next().ok_or("--threads needs a number")?;
                threads = v
                    .parse()
                    .ok()
                    .filter(|&n| n > 0)
                    .ok_or(format!("bad --threads value: {v}"))?;
            }
            "-h" | "--help" => return Err(USAGE.into()),
            other => return Err(format!("unknown argument: {other}\n{USAGE}")),
        }
    }
    Ok(Args {
        config: config.ok_or(USAGE)?,
        check,
        threads,
        no_supervisor,
    })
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
        Address::Unix(p) => Err(format!(
            "unix-socket backends are not supported yet: {}",
            p.display()
        )),
    }
}

fn listen_addr(a: &Address) -> Result<SocketAddr, String> {
    match a {
        // IPv4 any-address for now; dual-stack listeners come with the HTTP stage.
        Address::Any { port } => Ok(SocketAddr::from(([0, 0, 0, 0], *port))),
        Address::Ip(sa) => Ok(*sa),
        Address::Name { host, port } => Err(format!(
            "listen address must be an IP, not a name: {host}:{port}"
        )),
        Address::Unix(p) => Err(format!(
            "unix-socket listeners are not supported yet: {}",
            p.display()
        )),
    }
}

fn build(
    t: &TcpListener,
    rt: &Runtime,
    threads: usize,
    config_dir: Option<std::path::PathBuf>,
) -> Result<Listener, String> {
    let base_dir = config_dir.clone();
    let mut tls_builder = uniproxy_core::upstream::TlsBuilder::new(config_dir);
    let algo = Algo::try_from(&t.balance)
        .map_err(|e| format!("balance {} is not available for tcp", e.0))?;
    let servers = t
        .backends
        .iter()
        .map(|b| {
            let addr = resolve_backend(&b.addr)?;
            Ok(uniproxy_core::lb::ServerSpec {
                addr,
                weight: b.weight,
                backup: b.backup,
                max_connections: b.max_connections,
                tls: tls_builder.server(b, &t.backend_tls, addr)?,
                slowstart: b.slowstart,
                cookie: None,
                minconn: None,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    let addr = listen_addr(&t.listen)?;
    let shared = rt
        .listen_with(addr, &sockopts::listen_opts(&t.listen_opts), sockopts::accepted_opts(&t.listen_opts))
        .map_err(|e| format!("cannot listen on {addr}: {e}"))?;
    let send_proxy = match t.send_proxy {
        ProxyProtocol::Off => SendProxy::Off,
        ProxyProtocol::V1 => SendProxy::V1,
        ProxyProtocol::V2 => SendProxy::V2,
    };
    Ok(Listener {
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

/// HTTPS listener and certificates (files and ACME). `None` when no site wants HTTPS.
#[allow(clippy::type_complexity)]
fn https_listener(
    config: &uniproxy_config::Config,
    runtime: &Runtime,
    base: &std::path::Path,
) -> Result<
    Option<(
        SharedListener,
        Arc<uniproxy_http::TlsConfigs>,
        Option<certs::Acme>,
        Vec<String>,
    )>,
    String,
> {
    let Some(c) = certs::load(config)? else {
        return Ok(None);
    };
    let hosts = c.hosts.clone();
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
    let tls = Arc::new(tls);
    let addr = listen_addr(&config.listen.https)?;
    let shared = runtime
        .listen_with(
            addr,
            &sockopts::listen_opts(&config.listen.https_opts),
            sockopts::accepted_opts(&config.listen.https_opts),
        )
        .map_err(|e| format!("cannot listen on {addr}: {e}"))?;
    eprintln!("uniproxy: https {}", shared.local_addr());
    Ok(Some((shared, tls, c.acme, hosts)))
}

/// `run: { user, group, chroot }`: resolves the names (before any chroot) and drops.
fn drop_privileges(run: &uniproxy_config::model::RunAs) -> Result<(), String> {
    use uniproxy_io::privs;
    if run.user.is_none() && run.group.is_none() && run.chroot.is_none() {
        return Ok(());
    }
    let user = run
        .user
        .as_deref()
        .map(privs::lookup_user)
        .transpose()
        .map_err(|e| format!("run.user: {e}"))?;
    let group = run
        .group
        .as_deref()
        .map(privs::lookup_group)
        .transpose()
        .map_err(|e| format!("run.group: {e}"))?;
    let shown = user.as_ref().map_or_else(
        || "the current user".to_string(),
        |u| format!("{} ({})", u.name, u.uid),
    );
    privs::drop_privileges(&privs::Drop {
        user,
        group,
        chroot: run.chroot.clone(),
    })
    .map_err(|e| format!("run: {e}"))?;
    eprintln!(
        "uniproxy: running as {shown}{}",
        run.chroot
            .as_ref()
            .map_or(String::new(), |c| format!(", chroot {}", c.display()))
    );
    Ok(())
}

fn run() -> Result<(), String> {
    let args = parse_args()?;
    let src = std::fs::read_to_string(&args.config).map_err(|e| format!("{}: {e}", args.config))?;
    let config = uniproxy_config::from_yaml(&src, &args.config).map_err(|errs| {
        errs.iter()
            .map(|e| e.to_string())
            .collect::<Vec<_>>()
            .join("\n")
    })?;
    sockopts::check(&config)?;
    if let Some(note) = sockopts::backlog_note(&config, uniproxy_io::sock::max_backlog()) {
        eprintln!("uniproxy: note: {note}");
    }
    if args.check {
        // Users and groups must exist (looked up, not switched to).
        if let Some(u) = &config.run.user {
            uniproxy_io::privs::lookup_user(u).map_err(|e| format!("run.user: {e}"))?;
        }
        if let Some(g) = &config.run.group {
            uniproxy_io::privs::lookup_group(g).map_err(|e| format!("run.group: {e}"))?;
        }
        // ACLs and rules are compiled here too, so their errors show up in --check.
        if !config.sites.is_empty() {
            let config_dir = std::path::Path::new(&args.config)
                .parent()
                .map(std::path::Path::to_path_buf);
            HttpService::build(
                &config,
                HttpOptions {
                    config_dir,
                    ..HttpOptions::default()
                },
                resolve_backend,
            )?;
        }
        println!("Configuration is valid");
        return Ok(());
    }
    if config.tcp.is_empty() && config.sites.is_empty() {
        return Err("nothing to run: no sites and no tcp listeners".into());
    }

    let _ = HARD_STOP.set(config.run.hard_stop_after);
    // Single process: this is the master, so it writes the pid file (workers never do).
    if std::env::var_os(supervisor::WORKER_ENV).is_none()
        && let Some(p) = &config.run.pidfile
    {
        write_pidfile(p)?;
    }
    let runtime = Runtime::new(args.threads);
    let http = if config.sites.is_empty() {
        None
    } else {
        let config_dir = std::path::Path::new(&args.config)
            .parent()
            .map(std::path::Path::to_path_buf);
        let opts = HttpOptions {
            threads: args.threads,
            config_dir,
            ..HttpOptions::default()
        };
        let mut svc = HttpService::build(&config, opts, resolve_backend)?;
        let base = std::path::Path::new(&args.config)
            .parent()
            .unwrap_or(std::path::Path::new("."));
        let https = https_listener(&config, &runtime, base)?;
        let acme = https
            .as_ref()
            .and_then(|h| h.2.as_ref())
            .map(|a| a.challenges.clone());
        if let Some(store) = acme {
            svc = svc.with_acme_challenges(store);
        }
        if let Some((l, _, _, hosts)) = &https {
            svc = svc.with_https(hosts, l.local_addr().port());
        }
        let addr = listen_addr(&config.listen.http)?;
        let shared = runtime
            .listen_with(
                addr,
                &sockopts::listen_opts(&config.listen.http_opts),
                sockopts::accepted_opts(&config.listen.http_opts),
            )
            .map_err(|e| format!("cannot listen on {addr}: {e}"))?;
        eprintln!(
            "uniproxy: http {} -> {} site(s), {} thread(s)",
            shared.local_addr(),
            config.sites.len(),
            args.threads
        );
        let (https, acme) = match https {
            Some((l, tls, acme, _)) => (Some((l, tls)), acme),
            None => (None, None),
        };
        Some((Arc::new(svc), shared, https, Mutex::new(acme)))
    };
    let listeners = config
        .tcp
        .iter()
        .map(|t| {
            build(
                t,
                &runtime,
                args.threads,
                std::path::Path::new(&args.config)
                    .parent()
                    .map(std::path::Path::to_path_buf),
            )
        })
        .collect::<Result<Vec<_>, String>>()?;
    for l in &listeners {
        eprintln!(
            "uniproxy: tcp {} -> {} server(s), {} thread(s)",
            l.shared.local_addr(),
            l.pool.servers().len(),
            args.threads
        );
    }
    // Access log: one background writer, one lock-free ring per event-loop thread. The writer
    // also sends every line to the syslog targets, so no proxy thread waits on the network.
    let syslog = uniproxy_log::syslog_targets(
        &config.log.tag,
        config.log.targets.iter().map(|t| t.text.as_str()),
    )
    .map_err(|e| format!("log.targets: {e}"))?;
    let sink = match &config.log.access {
        AccessLog::Off => None,
        AccessLog::Stdout => Some(Sink::Stdout),
        AccessLog::Stderr => Some(Sink::Stderr),
        AccessLog::File(p) => Some(Sink::File(p.clone())),
    };
    let logger = match sink {
        Some(sink) => Some(Logger::start_with_syslog(
            sink,
            LogOptions::default(),
            syslog,
        )),
        // `access: off` with syslog targets: the lines still go to the targets.
        None if !syslog.is_empty() => Some(Logger::start_with_syslog(
            Sink::Discard,
            LogOptions::default(),
            syslog,
        )),
        None => None,
    };
    let log_handles: Arc<Vec<Mutex<Option<LogHandle>>>> = Arc::new(
        (0..args.threads)
            .map(|_| Mutex::new(logger.as_ref().map(Logger::handle)))
            .collect(),
    );
    let admin = config.listen.admin.as_ref().map(listen_addr).transpose()?;
    if let Some(a) = admin
        && !a.ip().is_loopback()
    {
        eprintln!(
            "uniproxy: warning: the admin endpoint {a} has no authentication and is not on a loopback \
             address; anyone who can reach it sees all statistics. Prefer 127.0.0.1 or an internal network."
        );
    }
    // Every port is open and every key file read: drop root now, before serving.
    drop_privileges(&config.run)?;
    if uniproxy_io::effective_uid() == 0 {
        eprintln!(
            "uniproxy: warning: running as root. Set run: {{ user: uniproxy }} to drop root after \
             the ports are open, or use a dedicated user with CAP_NET_BIND_SERVICE."
        );
    }
    // `run.cpu_map: auto`: thread i goes to the i-th CPU this process may use (Linux only).
    let cpus: Arc<Vec<usize>> = match config.run.cpu_map {
        CpuMap::Off => Arc::new(Vec::new()),
        CpuMap::Auto if cfg!(target_os = "linux") => {
            Arc::new(uniproxy_io::allowed_cpus().map_err(|e| format!("run.cpu_map: {e}"))?)
        }
        CpuMap::Auto => {
            eprintln!("uniproxy: note: run.cpu_map: auto works on Linux only; ignored on this system");
            Arc::new(Vec::new())
        }
    };
    let listeners = Arc::new(listeners);
    let (http_proxy, https_proxy) =
        (config.listen.http_opts.proxy_protocol, config.listen.https_opts.proxy_protocol);
    let admin_accepted = sockopts::accepted_opts(&config.listen.admin_opts);
    let http = Arc::new(http);
    // The config's parse tree and build temporaries are freed: give their pages back.
    uniproxy_io::mem::release_free_memory();
    // Every port is open: tell the master (if any) that this worker serves.
    uniproxy_io::inherit::signal_ready();
    runtime
        .run(move |ctx| {
            if !cpus.is_empty() {
                let cpu = cpus[ctx.index % cpus.len()];
                if let Err(e) = uniproxy_io::pin_current_thread(cpu) {
                    eprintln!("uniproxy: run.cpu_map: cannot pin thread {} to CPU {cpu}: {e}", ctx.index);
                }
            }
            let listeners = listeners.clone();
            let http = http.clone();
            let admin_accepted = admin_accepted.clone();
            let log = log_handles[ctx.index].lock().unwrap().take();
            async move {
                if let Some((svc, shared, https, acme)) = http.as_ref() {
                    if ctx.index == 0 {
                        for (pool, h) in svc.health_tasks() {
                            rt::spawn(run_tcp_checks(pool, h));
                        }
                        if let Some(a) = acme.lock().unwrap().take() {
                            rt::spawn(a.run());
                        }
                        if let Some(addr) = admin {
                            match rt::TcpListener::bind(addr).map(|l| l.with_accepted(admin_accepted.clone())) {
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
                        rt::spawn(serve_https_with(
                            tls_shared.local(&ctx),
                            worker.clone(),
                            tls.clone(),
                            https_proxy,
                        ));
                    }
                    rt::spawn(serve_http_with(shared.local(&ctx), worker, http_proxy));
                }
                for l in listeners.iter() {
                    if ctx.index == 0
                        && let Some(h) = &l.health
                    {
                        rt::spawn(run_tcp_checks(l.pool.clone(), h.clone()));
                    }
                    let accept = l.shared.local(&ctx);
                    rt::spawn(serve(
                        accept,
                        l.pool.picker(ctx.index),
                        Rc::new(l.cfg.clone()),
                    ));
                }
                std::future::pending::<()>().await;
            }
        })
        .map_err(|e| format!("runtime: {e}"))
}

/// Graceful shutdown: on the first SIGTERM/SIGINT stop accepting and let in-flight
/// connections finish for up to `run.hard_stop_after` (30 s by default); a second signal exits
/// at once.
fn install_signal_handling() {
    // Must happen before any other thread starts, so they all inherit the mask.
    if let Err(e) = uniproxy_io::signal::block_termination() {
        eprintln!("uniproxy: warning: cannot block termination signals: {e}");
        return;
    }
    std::thread::Builder::new()
        .name("uniproxy-signals".into())
        .spawn(|| {
            let sig = loop {
                match uniproxy_io::signal::wait_termination() {
                    Ok(libc::SIGHUP) => {
                        eprintln!("uniproxy: SIGHUP: reload is done by the master process (this one runs with --no-supervisor or as a worker)");
                    }
                    Ok(sig) => break sig,
                    Err(_) => return,
                }
            };
            eprintln!("uniproxy: signal {sig}: graceful shutdown (another signal exits now)");
            rt::begin_shutdown();
            std::thread::spawn(|| {
                if uniproxy_io::signal::wait_termination().is_ok() {
                    eprintln!("uniproxy: second signal: exiting now");
                    remove_pidfile();
                    std::process::exit(1);
                }
            });
            let grace = HARD_STOP.get().copied().unwrap_or(uniproxy_config::model::DEFAULT_HARD_STOP_AFTER);
            let t = std::time::Instant::now();
            loop {
                let live =
                    uniproxy_http::live_connections() + uniproxy_core::tcp::live_connections();
                if live == 0 && rt::accept_loops() == 0 {
                    eprintln!("uniproxy: all connections finished; exiting");
                    remove_pidfile();
                    std::process::exit(0);
                }
                if t.elapsed() >= grace {
                    eprintln!("uniproxy: {live} connection(s) still open after {grace:?}; exiting");
                    remove_pidfile();
                    std::process::exit(0);
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        })
        .expect("signal thread");
}

/// A worker whose master is gone (killed) finishes its connections and exits, instead of
/// running unsupervised forever.
fn watch_master() {
    let master = uniproxy_io::inherit::parent_pid();
    std::thread::Builder::new()
        .name("uniproxy-master-watch".into())
        .spawn(move || {
            loop {
                std::thread::sleep(Duration::from_secs(1));
                if uniproxy_io::inherit::parent_pid() != master {
                    eprintln!("uniproxy: the master process is gone: graceful shutdown");
                    let _ = uniproxy_io::inherit::kill(std::process::id(), libc::SIGTERM);
                    return;
                }
            }
        })
        .expect("master watch thread");
}

fn main() -> ExitCode {
    // Master unless this is a worker, a --check, or --no-supervisor.
    let worker = std::env::var_os(supervisor::WORKER_ENV).is_some();
    if !worker && let Ok(a) = parse_args() && !a.check && !a.no_supervisor {
        let mut args: Vec<String> = std::env::args().skip(1).collect();
        args.push("--no-supervisor".into());
        let code = supervisor::run(&a.config, a.threads, args);
        remove_pidfile();
        return code;
    }
    install_signal_handling();
    if worker {
        watch_master();
    }
    let code = match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    };
    remove_pidfile();
    code
}
