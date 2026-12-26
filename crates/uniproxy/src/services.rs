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
use uniproxy_config::model::{AccessLog, Address, EmailAlerts, ListenOptions, RunAs, SendHostname, TcpListener};
use uniproxy_core::agents::{AgentSet, EngineConfig, LogCallback};
use uniproxy_core::gate::Global;
use uniproxy_core::health::Begun;
use uniproxy_core::mail::{Alert, Mail};
use uniproxy_core::meter::Meters;
use uniproxy_core::names::Names;
use uniproxy_core::names::lookup::LookupSet;
use uniproxy_core::stick;
use uniproxy_core::tcp::{Handshake, PassOn, serve_and_pass};
use uniproxy_http::{FrontId, HttpOptions, HttpService, Worker, serve_http3};
use uniproxy_core::visit::Journal;
use uniproxy_config::log_routes::LogRoutes;
use uniproxy_io::privs::Rights;
use uniproxy_log::{Around, LogHandle, LogOptions, Logger, Sink};
use uniproxy_rt::{self as rt, Runtime, SharedListener, ThreadCtx};
use uniproxy_tls::ServedCerts;

use crate::certs::Files;
use crate::doors::Door;
use crate::newcomers::{Maker, Shared};
use crate::log_forward::{self, Forwarder};
use crate::peers::{self, Peers};
use crate::rings;
use crate::tcp_listeners::{self as tcpl, Tcp, listen};
use crate::tcp_log::{self, TcpFormat};
use crate::udp_listeners::{self, Udps};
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
    udp: Udps,
    /// The checks of all servers, taken by the thread that runs them.
    checks: Mutex<Vec<Begun>>,
    /// Counts what the listeners in `tcp` do.
    meters: Meters,
    /// The admin endpoint, taken by the thread that serves it.
    admin: Mutex<Option<AdminSlot>>,
    logs: ThreadLogs,
    tcp_logs: TcpLogs,
    /// The rings, and the addresses of the log servers.
    around: Around,
    log_forwards: Vec<Forwarder>,
    /// Follows the addresses of the servers until dropped.
    _names: Arc<Names>,
    /// The automatic update of OCSP responses (`tls.ocsp.update`), taken by the thread beside.
    ocsp: Mutex<Option<uniproxy_tls::OcspUpdater>>,
    /// The `mailers` sections, when the configuration has any.
    mail: Option<Arc<Mail>>,
    /// The `peers` sections with stick tables: run on their own background thread (`uniproxy-peers`).
    peers: Option<Peers>,
    /// Shared stick tables for periodic expiry purging on the checks background thread.
    stick: stick::Shared,
    /// The engines of `spoe`, until [`Services::start_after_drop`]: they connect to their agents at once.
    agents: Mutex<Vec<EngineConfig>>,
    /// Who the rules ask.
    lookups: Arc<LookupSet>,
}

/// The handles of one thread, one per logger, each taken once.
type ThreadLogs = Vec<Mutex<Option<Vec<LogHandle>>>>;

/// Where the lines of one TCP listener go: the logger and the layout.
struct TcpLayout {
    /// Index of the handle of the listener.
    logger: usize,
    /// The handles of the lists the lines go to as well (`to`).
    to: Vec<usize>,
    format: Arc<TcpFormat>,
}

/// The access log of the TCP and UDP listeners: the layouts, and the handles.
struct TcpLogs {
    /// By listener index, those of UDP after those of TCP. `None`: the listener writes no line.
    layouts: Vec<Option<TcpLayout>>,
    /// `log.separate_errors`.
    separate_errors: bool,
    handles: ThreadLogs,
    /// `log_profiles`, for the `do-log` lines of the rules of the listeners.
    profiles: Arc<uniproxy_http::log_line::Profiles>,
    /// The `loggers` lists by name, for `do-log to` of the listeners.
    named: Arc<Vec<(String, usize)>>,
}

struct Http {
    svc: Arc<HttpService>,
    doors: Vec<Door>,
    /// Somebody of its clients speaks TLS.
    has_tls: bool,
    http3: Option<uniproxy_quic::Listener>,
    /// Gets and renews certificates; runs on one thread.
    acme: Mutex<Option<certs::Acme>>,
    /// Makes and renews the certificates of `tls: internal`; on the same thread.
    internal: Mutex<Option<certs::Internal>>,
}

/// The settings of `tls.ocsp`, as the update task takes them: delays in seconds.
/// `run.jwt_decrypt_alg` and `run.jwt_decrypt_enc`.
fn jwt_algorithms(config: &Config) -> Result<(), String> {
    uniproxy_acl::conv::allow_only_jwe(config.run.jwt_decrypt_alg.as_deref(), config.run.jwt_decrypt_enc.as_deref()).map_err(|e| format!("run.jwt_decrypt: {e}"))
}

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
        // (Before there is a configuration of TLS.)
        uniproxy_tls::keep_keys(config.tls.keylog);
        if config.tls.keylog {
            note!("warning: tls.keylog: the rules and the logs can read the keys of the TLS sessions; whoever gets them can decipher a recording of the traffic. Turn it off when you are done");
        }
        uniproxy_core::health::spread::set(config.limits.spread_checks, config.limits.max_spread_checks);
        uniproxy_core::health::crowd::set_most(config.limits.max_checks);
        uniproxy_core::proxy_protocol::never_send_local(config.run.proxy_v2_never_local);
        uniproxy_admin::set_max_payload(config.api.max_payload.0 as usize);
        jwt_algorithms(config)?;
        uniproxy_core::health::set_node(&config.run.node.clone().or_else(uniproxy_log::system_hostname).unwrap_or_else(|| "uniproxy".to_string()));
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
        let spoe = uniproxy_core::agents::compile_registry(config, &acls)?;
        let lookups = Arc::new(servers::lookups(config)?);
        let issuers = Files::issuers(dir, &config.tls)?;
        let files = Files::of_config(dir, &config.tls, &issuers);
        let all = Common { files, config, runtime, threads, open_files, dir, names: &names, acls: &acls, mail: mail.as_ref(), stick: &stick, lookups: &lookups, spoe: &spoe };
        let mut certs = Arc::new(ServedCerts::default());
        let http = if config.sites.is_empty() { None } else { Some(http(&all, &certs)?) };
        if http.as_ref().is_none_or(|h| !h.has_tls) {
            // What was read to see whether a site wants HTTPS is served by nobody.
            certs = Arc::default();
        }
        // The sites and the listeners share the limits of the process.
        let global = http.as_ref().map_or_else(|| Global::of(&config.limits), |h| h.svc.global());
        let peers = if config.peers.is_empty() {
            None
        } else {
            Peers::build(config, &stick, dir)?
        };
        let tcp = config
            .tcp
            .iter()
            .map(|t| {
                let tls = tcp_tls(t, config, &certs, files)?;
                tcpl::build(&all, t, tls, &global)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let udp = Udps::build(&all)?;
        unread_lists(&acls)?;
        jwt_of_lines(&certs, &acls)?;
        let front = http.as_ref().is_some_and(|h| h.svc.checks_certs());
        if front || tcp.iter().any(|l| l.cfg.rules.as_ref().is_some_and(|r| r.checks_certs())) {
            let issuers = certs.clone();
            let revocations = uniproxy_tls::Revocations::start(ocsp_policy(&config.tls.ocsp), move || issuers.client_issuers());
            lookups.ask_about_certs(revocations.map_err(|e| format!("tls.ocsp: {e}"))?);
        }
        for l in &tcp {
            note!("tcp {} -> {} server(s), {threads} thread(s)", l.shared.local_addr(), l.pool.servers().len());
        }
        let routes = config.log_routes()?;
        let rings = Arc::new(rings::create(&config.rings)?);
        let around = Around { rings: rings.clone(), names: crate::log_servers::find(config)?, patient: lifecycle::after_crash() };
        let loggers = loggers(config, &routes, &around)?;
        let agents = Mutex::new(spoe_engines(config, &around)?);
        let log_forwards = log_forward::open(&config.log_forwards, &config.log.targets, &config.log.tag, log_hostname(config).as_deref(), &around, runtime)?;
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
            .zip(config.streams())
            .map(|(route, listener)| {
                let Some(route) = route else { return Ok(None) };
                let format = TcpFormat::compile(route, config.log.separate_errors, &acls).map_err(|e| format!("tcp {}: {e}", listener.listen))?;
                Ok(Some(TcpLayout { logger: route.handle, to: route.to.clone(), format: Arc::new(format) }))
            })
            .collect::<Result<Vec<_>, String>>()?;
        let profiles = Arc::new(uniproxy_http::log_line::compile_profiles(&config.log_profiles, &acls, &routes.profile_tags)?);
        let tcp_logs = TcpLogs { layouts, separate_errors: config.log.separate_errors, handles: handles(tcp.iter().any(|t| t.logging.on) || udp.each.iter().any(|u| u.logging.on)), profiles, named: Arc::new(routes.loggers.clone()) };
        // They write until they are dropped, and then what they hold.
        lifecycle::at_the_end(move || drop(loggers));
        let meters = Meters::new(tcp.iter().map(Tcp::listener).collect(), threads)?;
        if let Some(h) = http.as_ref().filter(|h| h.svc.has_statistics()) {
            let mut proxies = vec![h.svc.overview()];
            if !config.tcp.is_empty() {
                proxies.push(meters.overview().clone());
            }
            proxies.extend(udp.overview());
            let said = h.svc.show_statistics(Arc::new(uniproxy_admin::StatsKeeper::new(proxies, threads)))?;
            said.iter().for_each(|s| note!("warning: {s}"));
        }
        // (Who has the admin endpoint may ask for an update at any time.)
        let ocsp = (config.tls.ocsp.update || certs.wants_ocsp_update() || config.listen.admin.is_some()).then(|| uniproxy_tls::OcspUpdater::new(certs.clone(), ocsp_policy(&config.tls.ocsp)));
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
                let maker: Option<Box<dyn uniproxy_admin::ServerMaker>> = Some(Box::new(maker(config, http.as_ref(), &meters, &acls, dir, &tcp, &udp)));
                let peers = peers.as_ref().map(|p| p.shared());
                let mut admin = Admin { listen, certs, events, maker, peers, ..admin(&all, http.as_ref(), &meters, global.clone()) };
                admin.proxies.extend(udp.overview());
                admin.udp = udp.prometheus();
                admin.names.is_public = !shared.local_addr().is_local();
                lifecycle::at_the_end(uniproxy_admin::finish);
                Some((shared, admin, tls))
            }
            None => None,
        };
        let of_sites = http.iter().flat_map(|h| h.svc.pools());
        let of_tcp = tcp.iter().flat_map(|t| std::iter::once(&t.pool).chain(t.routes.iter().map(|r| &r.pool)));
        for pool in of_sites.chain(of_tcp).chain(udp.each.iter().map(|u| &u.pool)) {
            pool.servers().iter().for_each(|server| names.attach(server));
        }
        // All rules and log formats are compiled: the handshakes hear what they have to keep.
        uniproxy_core::greeting::keep_what_rules_read();
        let of_tcp = tcp.iter().flat_map(|l| std::iter::once((l.pool.clone(), l.checks.clone())).chain(l.routes.iter().map(|r| (r.pool.clone(), r.checks.clone()))));
        let checked: Vec<_> = http.iter().flat_map(|h| h.svc.health_tasks()).chain(of_tcp).chain(udp.each.iter().map(|u| (u.pool.clone(), u.checks.clone()))).collect();
        // The routes and TCP pools with a state file of their own, then the global file.
        let pool_files: Vec<(String, std::path::PathBuf)> = http.iter().flat_map(|h| h.svc.state_files()).chain(tcp.iter().flat_map(|l| l.state_files.clone())).chain(udp.each.iter().filter_map(|u| u.state_file.clone())).collect();
        if config.server_state.is_some() || !pool_files.is_empty() {
            let mut overviews: Vec<_> = http.iter().map(|h| h.svc.overview()).collect();
            if !config.tcp.is_empty() {
                overviews.push(meters.overview().clone());
            }
            overviews.extend(udp.overview());
            crate::server_state::start_pools(&pool_files, dir, &overviews, &checked);
            if let Some(state) = &config.server_state {
                crate::server_state::start(state, dir, overviews, &checked);
            }
        }
        if let Some(file) = &config.stats_file {
            let mut stats: Vec<_> = http.iter().map(|h| h.svc.overview()).collect();
            if !config.tcp.is_empty() {
                stats.push(meters.overview().clone());
            }
            stats.extend(udp.overview());
            crate::stats_file::start(file, dir, stats);
            lifecycle::at_the_end(crate::stats_file::save);
        }
        // Now, for the threads begin with their clients whenever each of them is ready.
        let checks = Mutex::new(checked.into_iter().map(|(pool, checks)| Begun::of(pool, checks)).collect());
        Ok(Services { global, checks, http, tcp, udp, meters, _names: names, mail, peers, stick, agents, lookups, admin: Mutex::new(admin), ocsp: Mutex::new(ocsp), logs, tcp_logs, around, log_forwards })
    }

    /// Before root becomes another user: makes the place where that one will write certificates. (Within a
    /// chroot it is the operator who makes it.)
    pub(crate) fn make_storage(&self, run: &RunAs) -> Result<(), String> {
        if uniproxy_io::effective_uid() == 0
            && run.chroot.is_none()
            && let (Some(user), group) = lifecycle::identity(run)?
            && let Some(http) = &self.http
        {
            let (uid, gid) = (Some(user.uid), group.or(Some(user.gid)));
            http.acme.lock().unwrap_or_else(|p| p.into_inner()).iter().for_each(|acme| acme.make_storage(uid, gid));
            http.internal.lock().unwrap_or_else(|p| p.into_inner()).iter().for_each(|internal| internal.make_storage(uid, gid));
        }
        Ok(())
    }

    /// Starts background network tasks that must run under the final unprivileged credentials
    /// (after [`lifecycle::drop_privileges`]).
    pub(crate) fn start_after_drop(&self, config: &Config) -> Result<(), String> {
        rings::forward(&self.around, &config.rings)?;
        let agents = std::mem::take(&mut *self.agents.lock().unwrap_or_else(|p| p.into_inner()));
        if !agents.is_empty() {
            self.lookups.ask_agents(Arc::new(AgentSet::start(agents)?));
        }
        if let Some(http) = &self.http {
            lifecycle::unless_after_crash(http.svc.start_disk_caches())?;
            if let Some(internal) = http.internal.lock().unwrap_or_else(|p| p.into_inner()).as_mut() {
                lifecycle::unless_after_crash(internal.begin(std::time::SystemTime::now()))?;
            }
        }
        let acme = self.http.as_ref().map(|h| h.acme.lock().unwrap_or_else(|p| p.into_inner()));
        if let Some(acme) = acme.as_ref().and_then(|acme| acme.as_ref()) {
            acme.check_storage(config.run.user.as_deref());
        }
        if config.run.chroot.is_some() && acme.is_some_and(|acme| acme.is_some()) {
            note!(
                "warning: run.chroot is set while ACME is enabled; ensure the ACME state directory, \
                 CA trust store, and resolver configuration exist inside the chroot"
            );
        }
        Ok(())
    }

    /// Makes the directories that the process could not make as the user that it will run as.
    pub(crate) fn before_drop(&self, config: &Config) -> Result<(), String> {
        let Some(http) = &self.http else { return Ok(()) };
        lifecycle::unless_after_crash(http.svc.make_cache_dirs(lifecycle::owner(&config.run)?, config.run.chroot.as_deref()))
    }

    /// Tells the workers before this one that it serves now. Nothing may fail after it.
    pub(crate) fn take_over(&self) {
        if let Some(listener) = self.http.as_ref().and_then(|h| h.http3.as_ref()) {
            listener.take_over();
        }
        self.udp.take_over();
    }

    /// What of the rights of root the rules and the servers of `config` need while it runs.
    pub(crate) fn rights(&self, config: &Config) -> Rights {
        let marks = self.http.as_ref().is_some_and(|h| h.svc.marks_packets()) || self.tcp.iter().any(|l| l.cfg.rules.as_ref().is_some_and(|r| r.marks_packets()));
        sockopts::rights(config, marks)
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
            if let Some(p) = &self.peers
                && let Err(e) = p.start()
            {
                note!("no thread for peers: {e}");
                lifecycle::end(1);
            }
        }
        self.log_forwards.iter().for_each(|f| f.run_on(ctx));
        let mut pass: Option<PassOn> = None;
        if let Some(h) = &self.http {
            let log = self.logs[ctx.index].lock().unwrap().take();
            let worker = Rc::new(Worker::new(h.svc.clone(), ctx.index, log));
            rt::spawn(worker.clone().sweep());
            h.doors.iter().for_each(|door| door.serve(ctx, worker.clone()));
            let (doors, taker) = (h.doors.clone(), worker.clone());
            pass = Some(Rc::new(move |to, passed| match doors.iter().find(|d| d.number() == to) {
                Some(door) => door.take_over(passed, taker.clone()),
                // (No site there has a certificate, so nobody listens. The client sees that it is closed.)
                None => drop(passed),
            }));
            if let Some(listener) = &h.http3 {
                match serve_http3(listener, ctx, worker) {
                    Ok(serving) => drop(rt::spawn(serving)),
                    Err(e) => note!("http3 {}: thread {}: {e}", listener.local_addr(), ctx.index),
                }
            }
        }
        let tcp_log = self.tcp_logs.handles[ctx.index].lock().unwrap().take().map(Rc::new);
        for (i, (l, meter)) in self.tcp.iter().zip(self.meters.of_thread(ctx.index)).enumerate() {
            let journal = self.tcp_logs.journal(i, tcp_log.as_ref(), || tcp_log::Listener {
                name: l.name(),
                pool: l.pool.clone(),
                routes: l.routes.iter().map(|r| (format!("{}/{}", l.name(), r.name), r.pool.clone())).collect(),
                gate: l.cfg.gate.clone(),
                meter: meter.clone(),
                logging: l.logging,
                separate_errors: self.tcp_logs.separate_errors,
            });
            let pickers = std::iter::once(&l.pool).chain(l.routes.iter().map(|r| &r.pool)).map(|p| p.picker(ctx.index)).collect();
            rt::spawn(serve_and_pass(l.shared.local(ctx), pickers, Rc::new(l.cfg.clone()), meter, journal, pass.clone()));
        }
        self.udp.run_on(ctx, |i, u, meter| {
            self.tcp_logs.journal(self.tcp.len() + i, tcp_log.as_ref(), || tcp_log::Listener {
                name: u.name(),
                pool: u.pool.clone(),
                routes: Vec::new(),
                gate: u.gate.clone(),
                meter: meter.clone(),
                logging: u.logging,
                separate_errors: self.tcp_logs.separate_errors,
            })
        });
    }
}

impl TcpLogs {
    /// The log of the listener `i`, which `told` describes; `None` if it has none.
    fn journal(&self, i: usize, logs: Option<&Rc<Vec<LogHandle>>>, told: impl FnOnce() -> tcp_log::Listener) -> Option<Journal> {
        // (A listener that writes no lines has no layout.)
        let (logs, layout) = (logs?, self.layouts[i].as_ref()?);
        let route = tcp_log::Route { logger: layout.logger, to: layout.to.clone(), named: self.named.clone() };
        Some(tcp_log::journal(told(), layout.format.clone(), logs.clone(), route, self.profiles.clone()))
    }
}

impl Services {
    /// Background work that is not for clients runs off the client threads:
    /// - `uniproxy-checks`: server health checks, alert mailers, and stick-table expiry sweeps.
    ///   Isolated from the admin endpoint so slow or heavy admin queries can never delay health
    ///   checks and mark healthy servers down.
    /// - `uniproxy-admin`: the admin endpoint, ACME renewals, and OCSP staple updates.
    fn run_beside(&self) {
        let mail: Vec<_> = self.mail.iter().flat_map(|m| m.sections()).cloned().collect();
        let checks = std::mem::take(&mut *self.checks.lock().unwrap());
        let stick = self.stick.clone();
        if !mail.is_empty() || !checks.is_empty() || !stick.tables.is_empty() {
            let work = move || async move {
                for section in mail {
                    rt::spawn(section.run());
                }
                checks.into_iter().for_each(Begun::run);
                if !stick.tables.is_empty() {
                    rt::spawn(stick::purge_loop(stick));
                }
                std::future::pending::<()>().await
            };
            if let Err(e) = rt::beside("uniproxy-checks", work) {
                note!("no thread for the health checks: {e}");
                lifecycle::end(1);
            }
        }

        let acme = self.http.as_ref().and_then(|h| h.acme.lock().unwrap().take());
        let internal = self.http.as_ref().and_then(|h| h.internal.lock().unwrap().take());
        let ocsp = self.ocsp.lock().unwrap().take();
        let admin = self.admin.lock().unwrap().take();
        if acme.is_some() || internal.is_some() || ocsp.is_some() || admin.is_some() {
            let work = move || async move {
                if let Some(acme) = acme {
                    rt::spawn(acme.run());
                }
                if let Some(internal) = internal {
                    rt::spawn(internal.run());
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
            if let Err(e) = rt::beside("uniproxy-admin", work) {
                note!("no thread for the admin endpoint: {e}");
                lifecycle::end(1);
            }
        }
    }
}

/// Compiles the sites without opening anything: `--check` reports errors in ACLs and rules too.
pub(crate) fn check(config: &Config, dir: Option<&Path>) -> Result<Vec<String>, String> {
    // Tells about names that are not found: a typo, or a server that is not there yet.
    let names = Arc::new(servers::names(config)?);
    let mail = Mail::build(config, names.clone(), &mail_host());
    let acls = acls(config, dir)?;
    let spoe = uniproxy_core::agents::compile_registry(config, &acls)?;
    uniproxy_core::global_vars::compile(&config.global_vars, &acls)?;
    for t in &config.tcp {
        // The servers are not built here, so their stick ids are checked when the listener starts.
        let tables = stick_tables(config, 1)?;
        tcpl::check_rules(config, &names, &acls, &spoe, t, &tables.tables)?;
        tcpl::warn_about_routes(t);
    }
    udp_listeners::check(config, &names, &acls, &spoe)?;
    rings::create(&config.rings)?;
    crate::log_servers::find(config)?;
    peers::check(config, &stick_tables(config, 1)?, dir)?;
    let routes = config.log_routes()?;
    for (route, listener) in routes.tcp.iter().zip(config.streams()) {
        if let Some(route) = route {
            TcpFormat::compile(route, config.log.separate_errors, &acls).map_err(|e| format!("tcp {}: {e}", listener.listen))?;
        }
    }
    let issuers = Files::issuers(dir, &config.tls)?;
    let (files, certs) = (Files::of_config(dir, &config.tls, &issuers), Arc::new(ServedCerts::default()));
    for t in &config.tcp {
        tcp_tls(t, config, &certs, files)?;
    }
    if let Some(t) = &config.listen.admin_tls {
        certs::admin(t, &certs, &config.tls.policy, files)?;
    }
    jwt_algorithms(config)?;
    let mut said = Vec::new();
    if !config.sites.is_empty() {
        let opts = http_options(&acls, dir, mail);
        said = HttpService::build_with(config, opts, &|b| servers::of_backend(&names, b))?.warnings;
        certs::https(config, &certs, files)?;
    }
    unread_lists(&acls)?;
    jwt_of_lines(&certs, &acls)?;
    Ok(said)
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
    // Before a rule names one of them.
    for (name, file) in &config.tls.jwt_certs {
        let path = dir.map_or_else(|| file.clone(), |dir| dir.join(file));
        acls.lists().token_keys().load(name, &path).map_err(|e| format!("tls.jwt_certs: {name}: {e}"))?;
    }
    let limits = uniproxy_core::pace::limits(&config.bandwidth, &acls)?;
    Ok(acls.with_bandwidth(limits))
}

/// The certificates that a crt-list says are for tokens too (`jwt on`).
fn jwt_of_lines(certs: &ServedCerts, acls: &AclSet) -> Result<(), String> {
    for (name, der) in certs.for_tokens() {
        acls.lists().token_keys().add(&name, &der).map_err(|e| format!("crt_lists: {name}: jwt: {e}"))?;
    }
    Ok(())
}

/// The sites find the lists and the bandwidth limits where the TCP listeners do.
fn http_options(acls: &AclSet, dir: Option<&Path>, mail: Option<Arc<Mail>>) -> HttpOptions {
    HttpOptions {
        config_dir: dir.map(Path::to_path_buf),
        lists: acls.lists().clone(),
        bandwidth: Some(acls.bandwidth().clone()),
        mail,
        after_crash: lifecycle::after_crash(),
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
pub(crate) struct Common<'a> {
    /// Where certificates are read from.
    pub(crate) files: Files<'a>,
    pub(crate) config: &'a Config,
    pub(crate) runtime: &'a Runtime,
    pub(crate) threads: usize,
    pub(crate) open_files: usize,
    /// The directory of the configuration.
    pub(crate) dir: Option<&'a Path>,
    pub(crate) names: &'a Names,
    pub(crate) acls: &'a AclSet,
    pub(crate) mail: Option<&'a Arc<Mail>>,
    pub(crate) stick: &'a stick::Shared,
    /// The `resolvers` sections, which `do-resolve` asks.
    pub(crate) lookups: &'a Arc<LookupSet>,
    /// Compiled SPOE engines for TCP listeners and rules.
    pub(crate) spoe: &'a uniproxy_rules::spoe::SpoeRegistry,
}

/// The stick tables of the process, and the instant they count from: the sites, the TCP listeners
/// and the `peers` sections all use this one set.
fn stick_tables(config: &Config, threads: usize) -> Result<stick::Shared, String> {
    let mut errors = Vec::new();
    let tables = stick::build_tables(config, threads, &mut errors);
    if errors.is_empty() { Ok(stick::Shared { tables: Arc::new(tables), epoch: Instant::now() }) } else { Err(errors.join("\n")) }
}

/// Every `do-resolve` of a listener names a `resolvers` section of the configuration.
fn http(all: &Common<'_>, certs: &Arc<ServedCerts>) -> Result<Http, String> {
    let &Common { config, runtime, threads, open_files, dir, names, .. } = all;
    let opts = HttpOptions { threads, open_files, stick: Some(all.stick.clone()), ..http_options(all.acls, dir, all.mail.cloned()) };
    let mut svc = HttpService::build_with(config, opts, &|b| servers::of_backend(names, b))?.with_lookups(all.lookups.clone());
    svc.warnings.iter().for_each(|w| note!("warning: {w}"));
    let certs::Https { main, more, acme, internal } = certs::https(config, certs, all.files)?;
    if let Some(a) = &acme {
        svc = svc.with_acme_challenges(a.challenges.clone());
    }
    let has_tls = main.is_some() || more.iter().any(Option::is_some);
    let (l, mut doors, mut http3) = (&config.listen, Vec::new(), None);
    // `https: off` leaves no site with a certificate, so there is an address with them.
    if let Some((h, address)) = main.zip(l.https.as_ref()) {
        doors = Door::open(runtime, FrontId::HTTPS, address, &l.https_opts, Some(h.tls))?;
        doors.iter().for_each(|d| note!("https {}", d.address()));
        svc = svc.with_https(&h.hosts, doors.first().and_then(|d| d.address().port()).unwrap_or(443));
        if let Some(list) = &h.crt {
            svc = svc.with_crt_lists(list.clone());
        }
        if let Some((listen, tls)) = l.http3.as_ref().zip(h.http3) {
            let listener = http3::open(listen, config, tls, threads)?;
            if let Some(port) = http3::advertised(listen, &listener) {
                svc = svc.with_http3(port);
            }
            svc.attach_listener(FrontId::HTTPS, listener.close_handle());
            http3 = Some(listener);
        }
    }
    if let Some(address) = &l.http {
        let plain = Door::open(runtime, FrontId::HTTP, address, &l.http_opts, None)?;
        let sites = config.sites.iter().filter(|s| s.listener.is_none()).count();
        plain.iter().for_each(|d| note!("http {} -> {sites} site(s), {threads} thread(s)", d.address()));
        doors.extend(plain);
    }
    for ((i, m), tls) in l.more.iter().enumerate().zip(more) {
        let (scheme, sites) = (if m.tls { "https" } else { "http" }, config.sites.iter().filter(|s| s.listener.as_ref() == Some(&m.name)).count());
        let own = Door::open(runtime, FrontId::more(i), &m.address, &m.opts, tls).map_err(|e| format!("listen.more.{}: {e}", m.name))?;
        own.iter().for_each(|d| note!("{}: {scheme} {} -> {sites} site(s)", m.name, d.address()));
        doors.extend(own);
    }
    doors.iter().for_each(|d| d.attach_to(&svc));
    if l.http3.is_some() && http3.is_none() {
        note!("note: listen.http3: no site is served over HTTPS, so none is over HTTP/3");
    }
    let svc = Arc::new(svc);
    if config.tracing.is_some() {
        // What is queued when the process ends goes out, also when a reload ends it.
        let traced = svc.clone();
        lifecycle::at_the_end(move || _ = traced.flush_traces(Duration::from_millis(1500)));
    }
    Ok(Http { svc, doors, has_tls, http3, acme: Mutex::new(acme), internal: Mutex::new(internal) })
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
fn loggers(config: &Config, routes: &LogRoutes, around: &Around) -> Result<Vec<Logger>, String> {
    let hostname = log_hostname(config);
    routes
        .writers
        .iter()
        .map(|spec| {
            let targets = spec.targets.iter().map(|t| t.text.as_str());
            let syslog = uniproxy_log::syslog_targets_in(&config.log.tag, hostname.clone(), around, targets).map_err(|e| format!("log.targets: {e}"))?;
            let sink = match (&config.log.access, spec.access) {
                (AccessLog::Stdout, true) => Sink::Stdout,
                (AccessLog::Stderr, true) => Sink::Stderr,
                (AccessLog::File(p), true) if around.patient => Sink::PatientFile(p.clone()),
                (AccessLog::File(p), true) => Sink::File(p.clone()),
                _ => Sink::Discard,
            };
            Logger::try_start_with_syslog(sink, LogOptions::default(), syslog).map_err(|e| format!("access log {e}"))
        })
        .collect()
}

/// The SPOE engines, each to have a thread of its own, with their activity logging (`SPOE.txt` section 4)
/// wired to syslog targets or stderr when enabled.
fn spoe_engines(config: &Config, around: &Around) -> Result<Vec<EngineConfig>, String> {
    let hostname = log_hostname(config);
    let mut spoe_loggers = Vec::new();
    let mut spoe_configs = Vec::with_capacity(config.spoe.len());
    for engine in &config.spoe {
        let callback: Option<LogCallback> = if engine.log.enabled {
            let mut targets: Vec<&str> = engine.log.targets.iter().map(|t| t.text.as_str()).collect();
            if engine.log.global {
                targets.extend(config.log.targets.iter().map(|t| t.text.as_str()));
            }
            for name in &engine.log.to {
                if let Some((_, list)) = config.loggers.iter().find(|(n, _)| n == &name.text) {
                    targets.extend(list.iter().map(|t| t.text.as_str()));
                }
            }
            let tag = engine.log.tag.as_deref().unwrap_or(&config.log.tag);
            if !targets.is_empty() {
                let syslog = uniproxy_log::syslog_targets_in(tag, hostname.clone(), around, targets)
                    .map_err(|e| format!("spoe.{}.log: {e}", engine.name))?;
                let logger = Logger::try_start_with_syslog(Sink::Discard, LogOptions::default(), syslog)
                    .map_err(|e| format!("spoe.{}.log: {e}", engine.name))?;
                let handle = Mutex::new(logger.handle_tagged(tag));
                spoe_loggers.push(logger);
                Some(Arc::new(move |is_error, line: &str| {
                    let level = if is_error {
                        uniproxy_log::Level::Warning
                    } else {
                        uniproxy_log::Level::Notice
                    };
                    if let Ok(h) = handle.lock() {
                        h.log_at(level, |lb| lb.push_str(line));
                    }
                }))
            } else {
                Some(Arc::new(|_is_error, line: &str| {
                    note!("{line}");
                }))
            }
        } else {
            None
        };
        spoe_configs.push(EngineConfig::from_model(engine, callback));
    }
    if !spoe_loggers.is_empty() {
        lifecycle::at_the_end(move || drop(spoe_loggers));
    }
    Ok(spoe_configs)
}

/// Makes the servers that the runtime API adds.
fn maker(config: &Config, http: Option<&Http>, meters: &Meters, acls: &AclSet, dir: Option<&Path>, tcp: &[Tcp], udp: &Udps) -> Maker {
    // One entry per backend of the statistics, in their order: each listener, then its routes.
    let shared = config.tcp.iter().zip(tcp).flat_map(|(t, l)| {
        let own = std::iter::once((t.pool.health.clone(), t.pool.server_socket.clone(), l.checks.alert().cloned()));
        let routes = t.routes.iter().filter(|r| r.use_route.is_none()).zip(&l.routes).map(|(r, lr)| (r.pool.health.clone(), r.pool.server_socket.clone(), lr.checks.alert().cloned()));
        own.chain(routes).map(|(health, socket, alert)| Shared { health, socket, alert, datagrams: false })
    });
    let tcp = meters.overview().backends.iter().map(|b| b.name.clone()).zip(shared);
    let of_udp = config.udp.iter().zip(&udp.each).map(|(u, l)| {
        let pool = &u.base.pool;
        (l.name(), Shared { health: pool.health.clone(), socket: pool.server_socket.clone(), alert: l.checks.alert().cloned(), datagrams: true })
    });
    Maker {
        guids: crate::newcomers::config_guids(config),
        http: http.map(|h| h.svc.clone()),
        tcp: tcp.chain(of_udp).collect(),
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
        acme: http.and_then(|h| h.acme.lock().unwrap_or_else(|p| p.into_inner()).as_ref().map(|a| Box::new(certs::AcmeRuntime(a.control())) as _)),
        peers: None,
        traces: http.filter(|_| config.tracing.is_some()).map(|h| {
            let svc = h.svc.clone();
            Box::new(move || svc.trace_counts()) as _
        }),
        mirrors: http.filter(|h| !h.svc.mirrors().is_empty()).map(|h| {
            let svc = h.svc.clone();
            Box::new(move || svc.mirrors()) as _
        }),
        internal_ca: http.and_then(|h| h.internal.lock().unwrap_or_else(|p| p.into_inner()).as_ref().map(certs::Internal::root)),
        udp: None,
        vrrp: crate::vrrp::reader().map(|read| Box::new(read) as _),
    }
}

/// Effective listener options for `listen.admin`: filesystem Unix sockets default to owner-only
/// `0600` when no `mode` is specified, and an explicit world-accessible mode (`mode & 0o007 != 0`)
/// is returned so the caller logs a warning.
pub(crate) fn admin_unix_opts(address: &Address, opts: &ListenOptions) -> (ListenOptions, Option<u32>) {
    let Address::Unix(u) = address else {
        return (opts.clone(), None);
    };
    if u.path().is_none() {
        return (opts.clone(), None);
    }
    match opts.mode {
        None => {
            let mut restricted = opts.clone();
            restricted.mode = Some(0o600);
            (restricted, None)
        }
        Some(mode) => (opts.clone(), (mode & 0o007 != 0).then_some(mode)),
    }
}

fn admin_listener(address: &Address, opts: &ListenOptions) -> Result<SharedListener, String> {
    let (effective, world_mode) = admin_unix_opts(address, opts);
    if let Some(mode) = world_mode {
        note!(
            "warning: listen.admin {address} has mode {mode:04o}, allowing other local users to reach \
             the admin socket; prefer 0600 or 0660"
        );
    }
    // One thread serves it: a single socket.
    let shared = listen(&Runtime::new(1), address, &effective)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn admin_unix_socket_defaults_to_0600_and_warns_on_world_access() {
        let dir = std::env::temp_dir().join(format!("uniproxy-admin-mode-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("admin.sock");
        let unix = uniproxy_addr::UnixAddr::parse(&format!("unix:{}", sock.display()))
            .unwrap()
            .unwrap();
        let addr = Address::Unix(unix);

        // Default mode on a Unix admin socket must be 0600 with no warning.
        let (eff, warn) = admin_unix_opts(&addr, &ListenOptions::default());
        assert_eq!(eff.mode, Some(0o600));
        assert_eq!(warn, None);

        // Explicit group-only mode is preserved without a world-access warning.
        let group = ListenOptions { mode: Some(0o660), ..ListenOptions::default() };
        let (eff, warn) = admin_unix_opts(&addr, &group);
        assert_eq!(eff.mode, Some(0o660));
        assert_eq!(warn, None);

        // Explicit world-accessible mode triggers the warning.
        let world = ListenOptions { mode: Some(0o666), ..ListenOptions::default() };
        let (eff, warn) = admin_unix_opts(&addr, &world);
        assert_eq!(eff.mode, Some(0o666));
        assert_eq!(warn, Some(0o666));

        // TCP address is untouched.
        let tcp = Address::Ip("127.0.0.1:0".parse().unwrap());
        let (eff, warn) = admin_unix_opts(&tcp, &ListenOptions::default());
        assert_eq!(eff.mode, None);
        assert_eq!(warn, None);

        // Binding a real Unix admin socket with default options sets 0600 on disk.
        let listener = admin_listener(&addr, &ListenOptions::default()).unwrap();
        let mode = std::fs::symlink_metadata(&sock).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        drop(listener);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

