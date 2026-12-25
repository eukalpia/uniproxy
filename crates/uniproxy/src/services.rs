//! What the process serves: the sites over HTTP and HTTPS, TCP listeners, the admin endpoint and
//! the access log, built from the configuration and run on every event-loop thread.

use std::path::Path;
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use uniproxy_addr::Addr;
use uniproxy_acl::cond::AclSet;
use uniproxy_admin::{Admin, HostNames};
use uniproxy_config::Config;
use uniproxy_config::model::{AccessLog, Address, EmailAlerts, ListenOptions, SendHostname, TcpListener, TcpLogging};
use uniproxy_core::announce::Introduction;
use uniproxy_core::gate::{Frontend, Gate, Global};
use uniproxy_core::health::{Begun, Checks, ChecksBuilder};
use uniproxy_core::lb::{Addrs, Algo, Pool, ServerSpec};
use uniproxy_core::mail::{Alert, Mail};
use uniproxy_core::meter::{Listener, Meters};
use uniproxy_core::names::Names;
use uniproxy_core::stick;
use uniproxy_core::tcp_rules::TcpRules;
use uniproxy_core::tcp::{Handshake, TcpProxyConfig, serve};
use uniproxy_http::{Entrance, HttpOptions, HttpService, Worker, serve_http3, serve_http_with, serve_https_with};
use uniproxy_config::log_routes::LogRoutes;
use uniproxy_io::privs::Rights;
use uniproxy_log::{LogHandle, LogOptions, Logger, RingSet, Sink};
use uniproxy_rt::{self as rt, Runtime, SharedListener, ThreadCtx};
use uniproxy_tls::ServedCerts;

use crate::certs::Files;
use crate::newcomers::{Maker, Shared};
use crate::log_forward::{self, Forwarder};
use crate::peers::{self, Peers};
use crate::rings;
use crate::tcp_log::{self, TcpFormat};
use crate::{certs, http3, lifecycle, servers, sockopts};
use uniproxy_rt::note;

/// The admin endpoint until its thread takes it: listener, state, and the TLS configuration if any.
type AdminSlot = (SharedListener, Admin, Option<uniproxy_tls::ListenerTls>);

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
    /// The checks of all servers, taken by the thread that runs them.
    checks: Mutex<Vec<Begun>>,
    /// Counts what the listeners in `tcp` do.
    meters: Meters,
    /// The admin endpoint, taken by the thread that serves it.
    admin: Mutex<Option<AdminSlot>>,
    logs: ThreadLogs,
    tcp_logs: TcpLogs,
    log_forwards: Vec<Forwarder>,
    /// Follows the addresses of the servers until dropped.
    _names: Arc<Names>,
    /// The automatic update of OCSP responses (`tls.ocsp.update`), taken by the thread beside.
    ocsp: Mutex<Option<uniproxy_tls::OcspUpdater>>,
    /// The `mailers` sections, when the configuration has any.
    mail: Option<Arc<Mail>>,
    /// The `peers` sections with stick tables: their tasks start on thread 0.
    peers: Option<Peers>,
}

/// The handles of one thread, one per logger, each taken once.
type ThreadLogs = Vec<Mutex<Option<Vec<LogHandle>>>>;

/// Where the lines of one TCP listener go: the logger and the layout.
struct TcpLayout {
    /// Index of the handle of the listener.
    logger: usize,
    format: Arc<TcpFormat>,
}

/// The access log of the TCP listeners: the layouts, and the handles.
struct TcpLogs {
    /// By listener index. `None`: the listener writes no line.
    layouts: Vec<Option<TcpLayout>>,
    /// `log.separate_errors`.
    separate_errors: bool,
    handles: ThreadLogs,
}

struct Http {
    svc: Arc<HttpService>,
    /// `None`: `listen.http: off`.
    shared: Option<SharedListener>,
    /// What the listeners of HTTP and of HTTPS have of their own.
    own: (Entrance, Entrance),
    https: Option<(SharedListener, Arc<uniproxy_http::TlsConfigs>)>,
    http3: Option<uniproxy_quic::Listener>,
    /// Gets and renews certificates; runs on one thread.
    acme: Mutex<Option<certs::Acme>>,
}

/// The settings of `tls.ocsp`, as the update task takes them: delays in seconds.
fn ocsp_policy(o: &uniproxy_config::model::OcspUpdate) -> uniproxy_tls::OcspPolicy {
    uniproxy_tls::OcspPolicy {
        update: o.update,
        min_delay: i64::try_from(o.min_delay.as_secs()).unwrap_or(i64::MAX),
        max_delay: i64::try_from(o.max_delay.as_secs()).unwrap_or(i64::MAX),
        timeout: o.timeout,
        proxy: o.proxy.clone(),
    }
}

impl Services {
    /// `open_files`: how many files the sites may hold open to send them.
    pub(crate) fn build(config: &Config, runtime: &Runtime, threads: usize, open_files: usize, dir: Option<&Path>) -> Result<Services, String> {
        uniproxy_core::health::spread::set(config.limits.spread_checks, config.limits.max_spread_checks);
        let names = Arc::new(servers::names(config)?);
        let mail = Mail::build(config, names.clone(), &mail_host());
        let acls = acls(config, dir)?;
        // Before anything has a variable.
        uniproxy_rules::vars::set_limits(var_limits(config));
        uniproxy_rules::vars::set_from_map_max(config.limits.vars.from_map_max);
        uniproxy_core::stick::count::set_codes(config.http_codes);
        let global_vars = uniproxy_core::global_vars::compile(&config.global_vars, &acls)?;
        uniproxy_core::global_vars::set(&global_vars)?;
        let stick = stick_tables(config, threads)?;
        let all = Common { config, runtime, threads, open_files, dir, names: &names, acls: &acls, mail: mail.as_ref(), stick: &stick };
        let files = Files::of(dir);
        let mut certs = Arc::new(ServedCerts::default());
        let http = if config.sites.is_empty() { None } else { Some(http(&all, &certs)?) };
        if http.as_ref().is_none_or(|h| h.https.is_none()) {
            // What was read to see whether a site wants HTTPS is served by nobody.
            certs = Arc::default();
        }
        // The sites and the listeners share the limits of the process.
        let global = http.as_ref().map_or_else(|| Global::of(&config.limits), |h| h.svc.global());
        let peers = if config.peers.is_empty() {
            None
        } else {
            Peers::build(config, &stick, runtime, dir)?
        };
        let tcp = config
            .tcp
            .iter()
            .map(|t| {
                let tls = tcp_tls(t, config, &certs, files)?;
                tcp(&all, t, tls, &global)
            })
            .collect::<Result<Vec<_>, _>>()?;
        unread_lists(&acls)?;
        for l in &tcp {
            note!("tcp {} -> {} server(s), {threads} thread(s)", l.shared.local_addr(), l.pool.servers().len());
        }
        let routes = config.log_routes()?;
        let rings = Arc::new(rings::create(&config.rings)?);
        let loggers = loggers(config, &routes, &rings)?;
        rings::forward(&rings, &config.rings)?;
        let log_forwards = log_forward::open(&config.log_forwards, &config.log.targets, &config.log.tag, log_hostname(config).as_deref(), &rings, runtime)?;
        log_forwards.iter().for_each(|f| lifecycle::at_the_end(f.last_words()));
        // Each thread gets its own handle per handle spec: its ring, and the tag of the spec.
        let handles = |used: bool| -> ThreadLogs {
            (0..threads)
                .map(|_| {
                    let mine = routes.handles.iter().map(|h| loggers[h.writer].handle_tagged(&h.tag)).collect::<Vec<_>>();
                    Mutex::new((used && !mine.is_empty()).then_some(mine))
                })
                .collect()
        };
        let logs = handles(http.is_some());
        let layouts = routes
            .tcp
            .iter()
            .zip(&config.tcp)
            .map(|(route, listener)| {
                let Some(route) = route else { return Ok(None) };
                let format = TcpFormat::compile(route, config.log.separate_errors, &acls).map_err(|e| format!("tcp {}: {e}", listener.listen))?;
                Ok(Some(TcpLayout { logger: route.handle, format: Arc::new(format) }))
            })
            .collect::<Result<Vec<_>, String>>()?;
        let tcp_logs = TcpLogs { layouts, separate_errors: config.log.separate_errors, handles: handles(tcp.iter().any(|t| t.logging.on)) };
        // They write until they are dropped, and then what they hold.
        lifecycle::at_the_end(move || drop(loggers));
        let meters = Meters::new(tcp.iter().map(Tcp::listener).collect(), threads)?;
        let ocsp = config.tls.ocsp.update.then(|| uniproxy_tls::OcspUpdater::new(certs.clone(), ocsp_policy(&config.tls.ocsp)));
        let admin = match &config.listen.admin {
            Some(address) => {
                let shared = admin_listener(address, &config.listen.admin_opts)?;
                let tls = config.listen.admin_tls.as_ref().map(|t| certs::admin(t, &certs, &config.tls.policy, files)).transpose()?;
                if tls.is_none() && config.api.token.is_some() && !shared.local_addr().is_local() {
                    note!(
                        "warning: api.token is set and listen.admin {} is not on loopback without tls: the token \
                         and the commands go in the clear. Add listen.admin: {{address, tls: {{cert, key}}}}.",
                        shared.local_addr()
                    );
                }
                let listen = shared.local_addr().to_string();
                let events = Arc::new(rings::RingEvents::new(rings.clone(), &config.rings));
                let maker: Option<Box<dyn uniproxy_admin::ServerMaker>> = Some(Box::new(maker(config, http.as_ref(), &meters, &acls, dir, &tcp)));
                let peers = peers.as_ref().map(|p| p.shared());
                let mut admin = Admin { listen, certs, events, maker, peers, ..admin(&all, http.as_ref(), &meters, global.clone()) };
                admin.names.is_public = !shared.local_addr().is_local();
                lifecycle::at_the_end(uniproxy_admin::finish);
                Some((shared, admin, tls))
            }
            None => None,
        };
        let of_sites = http.iter().flat_map(|h| h.svc.pools());
        for pool in of_sites.chain(tcp.iter().map(|t| &t.pool)) {
            pool.servers().iter().for_each(|server| names.attach(server));
        }
        // All rules and log formats are compiled: the handshakes hear what they have to keep.
        uniproxy_core::greeting::keep_what_rules_read();
        let of_tcp = tcp.iter().map(|l| (l.pool.clone(), l.checks.clone()));
        let checked: Vec<_> = http.iter().flat_map(|h| h.svc.health_tasks()).chain(of_tcp).collect();
        if let Some(state) = &config.server_state {
            let mut overviews: Vec<_> = http.iter().map(|h| h.svc.overview()).collect();
            if !config.tcp.is_empty() {
                overviews.push(meters.overview().clone());
            }
            crate::server_state::start(state, dir, overviews, &checked);
        }
        // Now, for the threads begin with their clients whenever each of them is ready.
        let checks = Mutex::new(checked.into_iter().map(|(pool, checks)| Begun::of(pool, checks)).collect());
        Ok(Services { global, checks, http, tcp, meters, _names: names, mail, peers, admin: Mutex::new(admin), ocsp: Mutex::new(ocsp), logs, tcp_logs, log_forwards })
    }

    /// Tells the workers before this one that it serves now. Nothing may fail after it.
    pub(crate) fn take_over(&self) {
        if let Some(listener) = self.http.as_ref().and_then(|h| h.http3.as_ref()) {
            listener.take_over();
        }
    }

    /// What of the rights of root the rules and the servers of `config` need while it runs.
    pub(crate) fn rights(&self, config: &Config) -> Rights {
        let marks = self.http.as_ref().is_some_and(|h| h.svc.marks_packets()) || self.tcp.iter().any(|l| l.cfg.rules.as_ref().is_some_and(|r| r.marks_packets()));
        Rights { net_admin: marks, ..sockopts::servers_need(config) }
    }

    /// Whether this process, as the user that it runs as from now on, has these rights.
    pub(crate) fn check_rights(rights: Rights, config: &Config) -> Result<(), String> {
        if rights.net_admin {
            rt::may_mark().map_err(|e| format!("set-fc-mark, set-bc-mark: this process may not mark packets ({e}): it needs CAP_NET_ADMIN"))?;
        }
        sockopts::check_servers(config, true)
    }

    /// Starts this thread's share. Work that must happen once is done by thread 0.
    pub(crate) fn run_on(&self, ctx: &ThreadCtx) {
        if ctx.index == 0 {
            self.run_beside();
        }
        self.log_forwards.iter().for_each(|f| f.run_on(ctx));
        if let Some(p) = &self.peers {
            p.run_on(ctx);
        }
        if let Some(h) = &self.http {
            let log = self.logs[ctx.index].lock().unwrap().take();
            let worker = Rc::new(Worker::new(h.svc.clone(), ctx.index, log));
            rt::spawn(worker.clone().sweep());
            if let Some((shared, tls)) = &h.https {
                rt::spawn(serve_https_with(shared.local(ctx), worker.clone(), tls.clone(), h.own.1.clone()));
            }
            if let Some(listener) = &h.http3 {
                match serve_http3(listener, ctx, worker.clone()) {
                    Ok(serving) => drop(rt::spawn(serving)),
                    Err(e) => note!("http3 {}: thread {}: {e}", listener.local_addr(), ctx.index),
                }
            }
            if let Some(shared) = &h.shared {
                rt::spawn(serve_http_with(shared.local(ctx), worker, h.own.0.clone()));
            }
        }
        let tcp_log = self.tcp_logs.handles[ctx.index].lock().unwrap().take().map(Rc::new);
        for (i, (l, meter)) in self.tcp.iter().zip(self.meters.of_thread(ctx.index)).enumerate() {
            let journal = match (&tcp_log, &self.tcp_logs.layouts[i]) {
                (Some(logs), Some(layout)) if l.logging.on => {
                    let told = tcp_log::Listener {
                        name: l.name(),
                        pool: l.pool.clone(),
                        gate: l.cfg.gate.clone(),
                        meter: meter.clone(),
                        logging: l.logging,
                        separate_errors: self.tcp_logs.separate_errors,
                    };
                    Some(tcp_log::journal(told, layout.format.clone(), logs.clone(), layout.logger))
                }
                _ => None,
            };
            rt::spawn(serve(l.shared.local(ctx), l.pool.picker(ctx.index), Rc::new(l.cfg.clone()), meter, journal));
        }
    }
}

impl Services {
    /// What is not for clients has a thread of its own: the answers of the admin endpoint, the checks of
    /// the servers, the certificates and the mail. A long answer or a handshake there holds up nobody.
    fn run_beside(&self) {
        let mail: Vec<_> = self.mail.iter().flat_map(|m| m.sections()).cloned().collect();
        let checks = std::mem::take(&mut *self.checks.lock().unwrap());
        let acme = self.http.as_ref().and_then(|h| h.acme.lock().unwrap().take());
        let ocsp = self.ocsp.lock().unwrap().take();
        let admin = self.admin.lock().unwrap().take();
        let work = move || async move {
            for section in mail {
                rt::spawn(section.run());
            }
            checks.into_iter().for_each(Begun::run);
            if let Some(acme) = acme {
                rt::spawn(acme.run());
            }
            if let Some(ocsp) = ocsp {
                rt::spawn(ocsp.run());
            }
            if let Some((l, admin, tls)) = admin {
                let accept = l.local(&ThreadCtx { index: 0, threads: 1 });
                match tls {
                    None => uniproxy_admin::serve(accept, admin, |tcp| async move { Some(tcp) }).await,
                    Some(cfg) => {
                        let handshake = move |tcp| {
                            let cfg = cfg.clone();
                            async move { uniproxy_tls::TlsStream::accept(tcp, cfg.get(), ADMIN_HANDSHAKE).await.ok() }
                        };
                        uniproxy_admin::serve(accept, admin, handshake).await
                    }
                }
            }
            std::future::pending::<()>().await
        };
        if let Err(e) = rt::beside("uniproxy-beside", work) {
            note!("no thread for the checks and the admin endpoint: {e}");
            lifecycle::end(1);
        }
    }
}

/// Compiles the sites without opening anything: `--check` reports errors in ACLs and rules too.
pub(crate) fn check(config: &Config, dir: Option<&Path>) -> Result<(), String> {
    // Tells about names that are not found: a typo, or a server that is not there yet.
    let names = Arc::new(servers::names(config)?);
    let mail = Mail::build(config, names.clone(), &mail_host());
    let acls = acls(config, dir)?;
    uniproxy_core::global_vars::compile(&config.global_vars, &acls)?;
    for t in &config.tcp {
        let mut servers = Vec::new();
        for b in &t.backends {
            let named = |addrs: Addrs| b.name.clone().unwrap_or(addrs.name);
            servers.extend(servers::of_backend(&names, b)?.into_iter().map(named));
        }
        TcpRules::compile(&t.acls, &t.tcp_request, with_servers(&acls, servers))?;
    }
    rings::create(&config.rings)?;
    peers::check(config, &stick_tables(config, 1)?, dir)?;
    let routes = config.log_routes()?;
    for (route, listener) in routes.tcp.iter().zip(&config.tcp) {
        if let Some(route) = route {
            TcpFormat::compile(route, config.log.separate_errors, &acls).map_err(|e| format!("tcp {}: {e}", listener.listen))?;
        }
    }
    let (files, certs) = (Files::of(dir), Arc::new(ServedCerts::default()));
    for t in &config.tcp {
        tcp_tls(t, config, &certs, files)?;
    }
    if let Some(t) = &config.listen.admin_tls {
        certs::admin(t, &certs, &config.tls.policy, files)?;
    }
    if config.sites.is_empty() {
        return unread_lists(&acls);
    }
    let opts = http_options(&acls, dir, mail);
    HttpService::build_with(config, opts, &|b| servers::of_backend(&names, b))?;
    certs::https(config, &certs, files)?;
    unread_lists(&acls)
}

/// The TLS side of a TCP listener, if it has one.
fn tcp_tls(t: &TcpListener, config: &Config, certs: &Arc<ServedCerts>, files: Files<'_>) -> Result<Option<Handshake>, String> {
    let Some(tls) = &t.tls else { return Ok(None) };
    let limit = config.limits.handshake_timeout.unwrap_or(config.limits.header_timeout);
    let (config, crt) = certs::tcp(tls, certs, files, &format!("tcp {}", t.listen))?;
    Ok(Some(Handshake { config, crt, limit }))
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

/// `limits.vars`
fn var_limits(config: &Config) -> uniproxy_rules::vars::Limits {
    let uniproxy_config::model::VarLimits { global, proc, sess, txn, reqres, check, .. } = config.limits.vars;
    let [global, proc, sess, txn, reqres, check] = [global, proc, sess, txn, reqres, check].map(|n| usize::try_from(n).unwrap_or(usize::MAX));
    uniproxy_rules::vars::Limits { global, proc, sess, txn, reqres, check }
}

/// What the ACLs of all listeners share: a file or a map that several use is one list, and the
/// names of the stick tables.
fn acls(config: &Config, dir: Option<&Path>) -> Result<AclSet, String> {
    let acls = match dir {
        Some(d) => AclSet::new().with_base_dir(d),
        None => AclSet::new(),
    };
    let acls = acls.with_tables(config.stick_tables.iter().map(|t| t.name.clone()));
    let limits = uniproxy_core::pace::limits(&config.bandwidth, &acls)?;
    Ok(acls.with_bandwidth(limits))
}

/// The sites find the lists and the bandwidth limits where the TCP listeners do.
fn http_options(acls: &AclSet, dir: Option<&Path>, mail: Option<Arc<Mail>>) -> HttpOptions {
    HttpOptions {
        config_dir: dir.map(Path::to_path_buf),
        lists: acls.lists().clone(),
        bandwidth: Some(acls.bandwidth().clone()),
        mail,
        ..HttpOptions::default()
    }
}

/// The name of this machine in `EHLO` and `Message-ID`, when an alert does not say another.
/// Only letters, digits, `-` and `.`: anything else is the name of nothing a mail server knows.
fn mail_host() -> String {
    match uniproxy_log::system_hostname() {
        Some(h) if !h.is_empty() && h.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.') => h,
        _ => "localhost".to_string(),
    }
}

/// The alert handle of a proxy with `alerts`; `None` when it has none. `label` names the proxy in
/// the texts.
pub(crate) fn alert_of(alerts: Option<&EmailAlerts>, mail: Option<&Arc<Mail>>, label: &str) -> Result<Option<Alert>, String> {
    match (alerts, mail) {
        (Some(a), Some(m)) => m.alert(a, label).map(Some),
        (Some(_), None) => Err(format!("{label}: alerts without a mailers section")),
        (None, _) => Ok(None),
    }
}

/// What the sites and the TCP listeners are all built with.
struct Common<'a> {
    config: &'a Config,
    runtime: &'a Runtime,
    threads: usize,
    open_files: usize,
    /// The directory of the configuration.
    dir: Option<&'a Path>,
    names: &'a Names,
    acls: &'a AclSet,
    mail: Option<&'a Arc<Mail>>,
    stick: &'a stick::Shared,
}

/// The stick tables of the process, and the instant they count from: the sites, the TCP listeners
/// and the `peers` sections all use this one set.
fn stick_tables(config: &Config, threads: usize) -> Result<stick::Shared, String> {
    let mut errors = Vec::new();
    let tables = stick::build_tables(config, threads, &mut errors);
    if errors.is_empty() { Ok(stick::Shared { tables: Arc::new(tables), epoch: Instant::now() }) } else { Err(errors.join("\n")) }
}

fn http(all: &Common<'_>, certs: &Arc<ServedCerts>) -> Result<Http, String> {
    let &Common { config, runtime, threads, open_files, dir, names, .. } = all;
    let opts = HttpOptions { threads, open_files, stick: Some(all.stick.clone()), ..http_options(all.acls, dir, all.mail.cloned()) };
    let mut svc = HttpService::build_with(config, opts, &|b| servers::of_backend(names, b))?;
    let (mut https, mut http3, mut acme) = (None, None, None);
    // `https: off` leaves no site with a certificate, so there is an address with them.
    if let Some((h, address)) = certs::https(config, certs, Files::of(dir))?.zip(config.listen.https.as_ref()) {
        if let Some(a) = &h.acme {
            svc = svc.with_acme_challenges(a.challenges.clone());
        }
        let shared = listen(runtime, address, &config.listen.https_opts)?;
        note!("https {}", shared.local_addr());
        svc.attach_listener(true, shared.close_handle());
        svc = svc.with_https(&h.hosts, shared.local_addr().port().unwrap_or(443));
        if let Some(list) = &h.crt {
            svc = svc.with_crt_lists(list.clone());
        }
        if let Some((listen, tls)) = config.listen.http3.as_ref().zip(h.http3) {
            let listener = http3::open(listen, config, tls, threads)?;
            if let Some(port) = http3::advertised(listen, &listener) {
                svc = svc.with_http3(port);
            }
            svc.attach_listener(true, listener.close_handle());
            http3 = Some(listener);
        }
        acme = h.acme;
        https = Some((shared, Arc::new(h.tls)));
    }
    let shared = config.listen.http.as_ref().map(|a| listen(runtime, a, &config.listen.http_opts)).transpose()?;
    if let Some(s) = &shared {
        note!("http {} -> {} site(s), {threads} thread(s)", s.local_addr(), config.sites.len());
        svc.attach_listener(false, s.close_handle());
    }
    let of = |o: &ListenOptions| Entrance { proxy_protocol: o.proxy_protocol.clone(), idle_ping: o.idle_ping };
    let own = (of(&config.listen.http_opts), of(&config.listen.https_opts));
    if config.listen.http3.is_some() && http3.is_none() {
        note!("note: listen.http3: no site is served over HTTPS, so none is over HTTP/3");
    }
    Ok(Http { svc: Arc::new(svc), shared, own, https, http3, acme: Mutex::new(acme) })
}

/// The hostname of the syslog headers: `log-send-hostname`.
fn log_hostname(config: &Config) -> Option<String> {
    match &config.log.send_hostname {
        SendHostname::Default => config.run.node.clone().or_else(uniproxy_log::system_hostname),
        SendHostname::Off => None,
        SendHostname::Name(name) => Some(name.clone()),
    }
}

/// The access log: one background writer per logger, one lock-free ring per event-loop thread and
/// logger. Each writer also sends its lines to its syslog targets, so no proxy thread waits on the
/// network.
fn loggers(config: &Config, routes: &LogRoutes, rings: &RingSet) -> Result<Vec<Logger>, String> {
    let hostname = log_hostname(config);
    routes
        .writers
        .iter()
        .map(|spec| {
            let targets = spec.targets.iter().map(|t| t.text.as_str());
            let syslog = uniproxy_log::syslog_targets_in(&config.log.tag, hostname.clone(), rings, targets).map_err(|e| format!("log.targets: {e}"))?;
            let sink = match (&config.log.access, spec.access) {
                (AccessLog::Stdout, true) => Sink::Stdout,
                (AccessLog::Stderr, true) => Sink::Stderr,
                (AccessLog::File(p), true) => Sink::File(p.clone()),
                _ => Sink::Discard,
            };
            Logger::try_start_with_syslog(sink, LogOptions::default(), syslog).map_err(|e| format!("access log {e}"))
        })
        .collect()
}

/// Makes the servers that the runtime API adds.
fn maker(config: &Config, http: Option<&Http>, meters: &Meters, acls: &AclSet, dir: Option<&Path>, tcp: &[Tcp]) -> Maker {
    let shared = config.tcp.iter().zip(tcp).map(|(t, l)| Shared { health: t.health.clone(), socket: t.server_socket.clone(), alert: l.checks.alert().cloned() });
    Maker {
        guids: crate::newcomers::config_guids(config),
        http: http.map(|h| h.svc.clone()),
        tcp: meters.overview().backends.iter().map(|b| b.name.clone()).zip(shared).collect(),
        acls: acls.clone(),
        dir: dir.map(Path::to_path_buf),
    }
}

/// What the admin endpoint shows: the sites, if there are any, and the TCP listeners. Where it
/// listens, the certificates, the rings and the maker of servers are the caller's to fill in.
fn admin(all: &Common<'_>, http: Option<&Http>, meters: &Meters, global: Arc<Global>) -> Admin {
    let &Common { config, threads, names, acls, stick, .. } = all;
    let mut proxies: Vec<_> = http.iter().map(|h| h.svc.overview()).collect();
    if !config.tcp.is_empty() {
        proxies.push(meters.overview().clone());
    }
    let (tables, tables_epoch) = (stick.tables.clone(), stick.epoch);
    Admin {
        proxies,
        maker: None,
        tables,
        tables_epoch,
        lists: acls.lists().clone(),
        certs: Arc::default(),
        resolvers: names.resolvers().to_vec(),
        token: config.api.token.clone(),
        names: HostNames { allowed: config.listen.admin_names.clone(), is_public: false },
        threads,
        hard_maxconn: global.max_connections(),
        global,
        open_files: uniproxy_io::rlimit::open_files().ok().map(|(soft, _)| soft),
        listen: String::new(),
        started: Instant::now(),
        node: config.run.node.clone().or_else(uniproxy_log::system_hostname).unwrap_or_else(|| "uniproxy".to_string()),
        description: config.run.description.clone(),
        events: Arc::new(uniproxy_admin::NoEvents),
        peers: None,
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
    /// HAProxy `id` and `guid` of the listener's proxy.
    number: u32,
    guid: Option<Box<str>>,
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
            number: self.number,
            guid: self.guid.clone(),
        }
    }
}

fn tcp(all: &Common<'_>, t: &TcpListener, tls: Option<Handshake>, global: &Arc<Global>) -> Result<Tcp, String> {
    let &Common { names, acls, stick, .. } = all;
    let mut tls_builder = uniproxy_core::upstream::TlsBuilder::new(all.dir.map(Path::to_path_buf));
    let algo = Algo::try_from(&t.balance)
        .map_err(|e| format!("balance {} is not available for tcp", e.0))?;
    let mut specs = Vec::new();
    let mut checks = ChecksBuilder::new(&t.health, &t.backend_tls, acls)?;
    checks.alert(alert_of(t.alerts.as_ref(), all.mail, &format!("tcp {}", t.listen))?);
    for b in &t.backends {
        let to_server = tls_builder.server(b, &t.backend_tls)?;
        let introduction = Introduction::compile(b, &t.backend_tls, &t.server_socket, acls)?;
        let addrs = servers::of_backend(names, b)?;
        checks.add(b, addrs.len(), &mut tls_builder)?;
        specs.extend(addrs.into_iter().map(|a| ServerSpec::of(b, &t.server_socket, a, to_server.clone(), introduction.clone())));
    }
    let rules = TcpRules::compile(&t.acls, &t.tcp_request, with_servers(acls, specs.iter().map(ServerSpec::wanted_name)))?;
    let shared = listen(all.runtime, &t.listen, &t.listen_opts)?;
    let limits = Frontend { max_connections: t.max_connections, max_per_second: t.max_connections_per_second.unwrap_or(0), tls: tls.is_some() };
    let gate = Gate::of(format!("tcp:{}", shared.local_addr()), limits, global.clone());
    gate.attach(shared.close_handle());
    Ok(Tcp {
        number: t.ident.id,
        guid: t.ident.guid.as_ref().map(|g| g.value.as_str().into()),
        shared,
        pool: Pool::with_limits(specs, algo),
        checks: checks.done(),
        logging: t.logging,
        cfg: TcpProxyConfig {
            gate,
            connect_timeout: t.timeouts.connect,
            queue_timeout: t.timeouts.queue,
            patience: (&t.timeouts).into(),
            retries: t.retries,
            abort_on_close: t.abort_on_close,
            accept_proxy: t.accept_proxy.clone(),
            tls,
            proxy_header_timeout: Duration::from_secs(5),
            rules: rules.map(Arc::new),
            stick: (!stick.tables.is_empty()).then(|| stick.clone()),
        },
    })
}
