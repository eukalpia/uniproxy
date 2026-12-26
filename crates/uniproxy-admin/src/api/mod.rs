//! The runtime API (HAProxy stats-socket commands, `uniproxy-api`) over the live proxy:
//! statistics, server states, server controls, stick tables and lists. Names are those of the
//! statistics: backend `<host>#<n>` (n-th route of the site) or `tcp:<address>`, server
//! `<addr>#<k>` (or just `<addr>`).

pub(crate) mod caches;
mod certs;
mod crt_lists;
mod errors;
mod events;
mod frontends;
mod libs;
mod ocsp;
mod lists;
mod roster;
mod servers;

pub(crate) use servers::{ServerCtl, server_states};
mod quic;
mod sess;
pub(crate) mod stat;
mod tables;
mod trust;
mod wait;

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use uniproxy_api::{Activity, Backend, BackendCmd, CliSocket, Command, CounterScope, ErrorReport, FrontendControl, Info, Level, QuicQuery, RateLimit, ServerConns, ServerControl, ServerRef, ServerState, Session, StatRow, TableSummary, WaitCondition, SessQuery, SessionRows};
use uniproxy_acl::sample::Sample;
use uniproxy_core::gate::Fast;
use uniproxy_core::lb::{Pool, Server};
use uniproxy_core::overview;
use uniproxy_core::sessions;
use uniproxy_rt::overload;

use crate::Admin;
use crate::budget::{BytesGuard, MAX_ADMIN_REPLY, MAX_UNAUTH_API_REPLY};
use frontends::FrontendCtl;
use tables::TableCtl;

/// `set anon global-key`: the key of the anonymized mode when a session turns it on without one.
static GLOBAL_ANON_KEY: AtomicU32 = AtomicU32::new(0);

/// `run.anon_key`: the global key that the process starts with.
pub(crate) fn set_global_anon_key(key: u32) {
    GLOBAL_ANON_KEY.store(key, Ordering::Relaxed);
}

/// The server of `pool` that `name` names: by its name, by `#<id>` as HAProxy, or by its address.
pub(crate) fn find(pool: &Pool, name: &str) -> Option<Arc<Server>> {
    if let Some(id) = numbered(name) {
        return pool.servers().iter().find(|s| s.id() == id).cloned();
    }
    pool.server_named(name).or_else(|| pool.servers().iter().find(|s| s.addr().to_string() == name).cloned())
}

/// `#<id>`: the number that a name written with `#` stands for.
pub(crate) fn numbered(name: &str) -> Option<u32> {
    name.strip_prefix('#')?.parse().ok()
}

/// Whether `name` names this backend: by its name, or by `#<id>` (its proxy's `id`).
pub(crate) fn names(b: &overview::Backend, name: &str) -> bool {
    match numbered(name) {
        Some(n) => n == b.number,
        None => b.name == name,
    }
}

/// Commands in one request: enough to change every server of a large backend at once.
const MAX_COMMANDS: usize = 1024;

/// Appends `piece` to `out` without exceeding `max_reply` or the shared in-flight byte budget.
/// Returns `false` when either bound is reached and the rest of the batch must stop.
fn append_bounded(out: &mut String, piece: &str, max_reply: usize, bytes: &mut BytesGuard) -> bool {
    let per_reply = max_reply.saturating_sub(out.len());
    let shared = bytes.available();
    let room = per_reply.min(shared);
    if piece.len() <= room && bytes.try_grow(piece.len()) {
        out.push_str(piece);
        return true;
    }
    let mut cut = piece.floor_char_boundary(room);
    if let Some(nl) = piece[..cut].rfind('\n') {
        cut = nl + 1;
    }
    if cut > 0 && bytes.try_grow(cut) {
        out.push_str(&piece[..cut]);
    }
    let notice = if shared < per_reply {
        "the admin reply memory budget is full: the rest is not run\n".to_owned()
    } else {
        format!("the reply is longer than {max_reply} bytes: the rest is not run\n")
    };
    out.push_str(&notice);
    false
}

/// Runs the commands of a request body at `level` and returns the reply text. A payload (`<<`)
/// runs over the following lines of the body. Yields between commands so timeouts fire and other
/// tasks on the admin thread keep making progress.
pub(crate) async fn run(admin: &Admin, body: &str, level: Level, bytes: &mut BytesGuard) -> String {
    let limits = uniproxy_api::Limits { max_payload_len: crate::request::body_limit(), ..uniproxy_api::Limits::default() };
    let commands = match uniproxy_api::parse_text_with_limits(body, &limits) {
        Ok(c) => c,
        Err(e) => return format!("{e}\n"),
    };
    if commands.len() > MAX_COMMANDS {
        return format!("{} commands in one request: at most {MAX_COMMANDS}\n", commands.len());
    }
    let max_reply = if level >= Level::Admin { MAX_ADMIN_REPLY } else { MAX_UNAUTH_API_REPLY };
    let mut session = Session::new(level);
    let mut api = Api::new(admin);
    let mut out = String::new();
    for (idx, command) in commands.iter().enumerate() {
        if idx > 0 {
            uniproxy_rt::yield_now().await;
        }
        let allowed = session.level() >= command.required_level();
        match command {
            Command::Wait { delay, condition, .. } if allowed => {
                api.waited = Some(wait::run(&api, *delay, condition.as_ref()).await);
            }
            Command::ShowSess(query) if allowed => {
                api.threads.sessions = Some(sess::list(&api, query, uniproxy_api::MAX_SESSIONS_SHOWN).await);
            }
            Command::ShowQuic(query) if allowed => {
                api.threads.quic = Some(quic::list(&api, query, uniproxy_api::MAX_SESSIONS_SHOWN).await);
            }
            Command::ShutdownSession { id } if allowed => api.threads.killed = sessions::kill(*id).await,
            Command::ShowCache if allowed => api.threads.caches = caches::show().await,
            Command::ClearCache { site } if allowed => api.threads.cleared = Some(caches::clear(site.clone()).await),
            _ => {}
        }
        let reply = uniproxy_api::execute(command, &mut session, &mut api);
        if !append_bounded(&mut out, &reply.text, max_reply, bytes) || reply.close {
            break;
        }
    }
    out
}

/// One request's view of the proxy. Cheap to make.
pub(crate) struct Api<'a> {
    admin: &'a Admin,
    server: Option<ServerCtl>,
    table: Option<TableCtl>,
    frontend: Option<FrontendCtl>,
    threads: Said,
    /// How a `wait` has ended.
    waited: Option<Result<String, String>>,
}

/// What the threads of the proxy have said about the command that runs next.
#[derive(Default)]
struct Said {
    /// For `show sess`.
    sessions: Option<Result<SessionRows, String>>,
    /// For `show quic`.
    quic: Option<SessionRows>,
    /// `shutdown session` has found the connection.
    killed: bool,
    /// For `show cache`.
    caches: String,
    /// For `clear cache`.
    cleared: Option<Result<String, String>>,
}

impl<'a> Api<'a> {
    pub(crate) fn new(admin: &'a Admin) -> Self {
        Api { admin, server: None, table: None, frontend: None, threads: Said::default(), waited: None }
    }

    fn backends(&self) -> impl Iterator<Item = &'a overview::Backend> + use<'a> {
        self.admin.proxies.iter().flat_map(|p| &p.backends)
    }

    fn found(&self, backend: &str, server: &str) -> Option<Arc<Server>> {
        find(&self.backends().find(|b| names(b, backend))?.pool, server)
    }
}

impl Backend for Api<'_> {
    fn info(&self) -> Info {
        let mut i = Info::default();
        i.set("Name", "UniProxy");
        i.set("Version", env!("CARGO_PKG_VERSION"));
        i.set("Nbproc", "1");
        i.set("Process_num", "1");
        i.set("Pid", std::process::id().to_string());
        i.set("Nbthread", self.admin.threads.to_string());
        let up = self.admin.started.elapsed().as_secs();
        i.set("Uptime_sec", up.to_string());
        i.set("Uptime", format!("{}d {}h{:02}m{:02}s", up / 86400, up / 3600 % 24, up / 60 % 60, up % 60));
        let start = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs().saturating_sub(up);
        i.set("Start_time_sec", start.to_string());
        i.set("Maxconn", self.admin.global.max_connections().to_string());
        i.set("Hard_maxconn", self.admin.hard_maxconn.to_string());
        // As the open-files sizing reckons it: two descriptors per connection and room for the rest.
        i.set("Maxsock", (2 * u64::from(self.admin.hard_maxconn) + 1024).to_string());
        if let Some(soft) = self.admin.open_files {
            i.set("Ulimit-n", soft.to_string());
        }
        let g = &self.admin.global;
        i.set("ConnRateLimit", g.max_per_second(Fast::Connections).to_string());
        i.set("SessRateLimit", g.max_per_second(Fast::Sessions).to_string());
        i.set("SslRateLimit", g.max_per_second(Fast::Tls).to_string());
        i.set("CurrSslConns", g.open_tls().to_string());
        i.set("MaxSslConns", g.max_tls_connections().unwrap_or(0).to_string());
        i.set("MaxconnReached", g.was_full().to_string());
        // Not HAProxy's: those that rested and were ended because all places were taken.
        i.set("CumIdleConnsEvicted", g.evicted().to_string());
        i.set("Idle_pct", overload::idle().to_string());
        // Not set: Run_queue (no runnable-task count), Memmax_MB and PoolAlloc_MB (no allocator).
        let all = self.admin.snapshot().frontends;
        i.set("CurrConns", all.iter().map(|f| f.connections_current).sum::<i64>().max(0).to_string());
        i.set("CumConns", all.iter().map(|f| f.connections_total).sum::<u64>().to_string());
        i.set("ConnRate", all.iter().map(|f| f.connections_rate).sum::<u64>().to_string());
        i.set("CumReq", all.iter().map(|f| f.requests_total).sum::<u64>().to_string());
        i.set("node", self.admin.node.clone());
        if let Some(d) = &self.admin.description {
            i.set("description", d.clone());
        }
        i
    }

    fn stats(&self) -> Vec<StatRow> {
        stat::rows(&self.admin.proxies)
    }

    fn wait_check(&self, condition: &WaitCondition) -> Result<bool, String> {
        wait::check(self, condition)
    }

    fn waited(&mut self) -> Result<String, String> {
        self.waited.take().unwrap_or_else(|| Err("Interrupted.".to_owned()))
    }

    fn sessions(&self, _: &SessQuery, _: usize) -> Result<SessionRows, String> {
        self.threads.sessions.clone().unwrap_or_else(|| Ok(SessionRows::default()))
    }

    fn show_cache(&self) -> String {
        self.threads.caches.clone()
    }

    fn clear_cache(&mut self, _: Option<&str>) -> Result<String, String> {
        self.threads.cleared.take().unwrap_or_else(|| Err("No such cache.".to_owned()))
    }

    fn quic_conns(&self, _: &QuicQuery, _: usize) -> Result<SessionRows, String> {
        Ok(self.threads.quic.clone().unwrap_or_default())
    }

    fn shutdown_session(&mut self, _: u64) -> Result<(), String> {
        if self.threads.killed { Ok(()) } else { Err("No such session (use 'show sess').".into()) }
    }

    fn anon_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.admin.proxies.iter().flat_map(|p| &p.frontends).map(|g| g.name().to_string()).collect();
        for b in self.backends() {
            names.push(b.name.clone());
            for s in b.pool.servers().iter() {
                names.push(s.name().to_string());
                names.push(s.addr().to_string());
            }
        }
        names
    }

    fn anon_global_key(&self) -> u32 {
        GLOBAL_ANON_KEY.load(Ordering::Relaxed)
    }

    fn set_anon_global_key(&mut self, key: u32) -> Result<(), String> {
        GLOBAL_ANON_KEY.store(key, Ordering::Relaxed);
        Ok(())
    }

    fn process_var(&self, name: &str) -> Option<(&'static str, String)> {
        let value = uniproxy_rules::vars::process_value(name)?;
        Some(match value {
            Sample::Bool(b) => ("bool", b.to_string()),
            Sample::Int(n) => ("sint", n.to_string()),
            Sample::Ip(IpAddr::V4(a)) => ("ipv4", a.to_string()),
            Sample::Ip(IpAddr::V6(a)) => ("ipv6", a.to_string()),
            Sample::Str(b) => ("str", String::from_utf8_lossy(&b).into_owned()),
            Sample::Bin(b) => ("bin", String::from_utf8_lossy(&b).into_owned()),
        })
    }

    fn set_process_var(&mut self, name: &str, text: &str) -> Result<(), String> {
        let allowed = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-');
        let valid = name.strip_prefix("proc.").is_some_and(|n| (1..=59).contains(&n.len()) && n.bytes().all(allowed));
        if !valid {
            return Err("Only process-wide variables can be set: a name of 'proc.' and letters, digits, '_', '.' or '-'.".into());
        }
        uniproxy_rules::vars::set_process_value(name, Some(Sample::Str(text.as_bytes().to_vec().into())))
            .map_err(str::to_owned)
    }

    fn errors(&self) -> Vec<ErrorReport> {
        errors::reports()
    }

    fn event_rings(&self) -> Vec<uniproxy_api::EventRing> {
        events::rings(&*self.admin.events)
    }

    fn event_lines(&self, ring: &str) -> Option<Vec<Vec<u8>>> {
        self.admin.events.lines(ring)
    }

    fn startup_logs(&self) -> String {
        uniproxy_rt::note::startup_logs()
    }

    fn servers(&self) -> Vec<ServerState> {
        servers::server_states(&self.admin.proxies)
    }

    fn filters(&self, proxy: &str) -> Option<Vec<uniproxy_api::filters::Filter>> {
        if let Some(b) = self.backends().find(|b| names(b, proxy)) {
            return Some(b.filters.iter().map(|f| uniproxy_api::filters::Filter { class: f.class.to_owned(), id: f.id.clone(), args: f.args.clone() }).collect());
        }
        // The rules and blocks of a site belong to its routes here: a frontend has none of its own.
        self.admin.proxies.iter().flat_map(|o| &o.frontends).any(|f| f.name() == proxy).then(Vec::new)
    }

    fn libs(&self) -> Vec<(String, String)> {
        libs::packages()
    }

    fn server_conns(&self) -> ServerConns {
        let mut all = servers::conns(&self.admin.proxies);
        all.threads = self.admin.threads;
        all
    }

    fn backend_names(&self) -> Vec<String> {
        self.backends().map(|b| b.name.clone()).collect()
    }

    fn has_backend(&self, name: &str) -> bool {
        self.backends().any(|b| names(b, name))
    }

    fn backend_name(&self, name: &str) -> Option<String> {
        self.backends().find(|b| names(b, name)).map(|b| b.name.clone())
    }

    fn resolve(&self, target: &ServerRef) -> ServerRef {
        if self.found(&target.backend, &target.server).is_some() {
            return target.clone();
        }
        let whole = format!("{}/{}", target.backend, target.server);
        let ways = || whole.match_indices('/').map(|(at, _)| (&whole[..at], &whole[at + 1..]));
        let found = ways().find(|(backend, server)| self.found(backend, server).is_some());
        // Without such a server, the backend at least is told right.
        let (backend, server) = found.or_else(|| ways().rfind(|(backend, _)| self.has_backend(backend))).unwrap_or((&target.backend, &target.server));
        ServerRef { backend: backend.to_owned(), server: server.to_owned() }
    }

    fn control_backend(&mut self, cmd: &BackendCmd) -> Result<(), String> {
        let name = match cmd {
            BackendCmd::Publish(n) | BackendCmd::Unpublish(n) | BackendCmd::EnableDynamicCookie(n) | BackendCmd::DisableDynamicCookie(n) => n,
            BackendCmd::SetDynamicCookieKey { backend, .. } => backend,
        };
        let found = self.backends().find(|b| names(b, name)).ok_or("No such backend.")?;
        match cmd {
            BackendCmd::Publish(_) | BackendCmd::Unpublish(_) => {
                let flag = found.published.as_ref().ok_or("Only the backends of HTTP routes can be published.")?;
                flag.store(matches!(cmd, BackendCmd::Publish(_)), Ordering::Relaxed);
                Ok(())
            }
            BackendCmd::EnableDynamicCookie(_) | BackendCmd::DisableDynamicCookie(_) => {
                let cookies = found.pool.dynamic_cookies().ok_or("This backend has no cookie.")?;
                cookies.turn(matches!(cmd, BackendCmd::EnableDynamicCookie(_))).map_err(str::to_owned)
            }
            BackendCmd::SetDynamicCookieKey { key, .. } => found.pool.set_dynamic_key(key.as_bytes()).map_err(str::to_owned),
        }
    }

    fn server(&mut self, backend: &str, server: &str) -> Option<&mut dyn ServerControl> {
        let found = self.found(backend, server)?;
        Some(self.server.insert(ServerCtl(found)))
    }

    fn dump_stats_file(&self) -> Option<String> {
        Some(self.admin.proxies.iter().map(|p| p.stats.stats_file()).collect())
    }

    fn clear_counters(&mut self, scope: &CounterScope) -> Result<(), String> {
        match scope {
            // `clear counters`: the maxima only, which the operator may reset.
            CounterScope::Default => {
                for p in &self.admin.proxies {
                    p.stats.clear_maxima();
                    p.sockets.iter().for_each(|s| s.clear(false));
                    p.backends.iter().for_each(|b| b.pool.clear_queued_most());
                }
                Ok(())
            }
            CounterScope::All => {
                for p in &self.admin.proxies {
                    p.stats.clear_all();
                    p.sockets.iter().for_each(|s| s.clear(true));
                    p.backends.iter().for_each(|b| b.pool.clear_queued_most());
                }
                Ok(())
            }
            CounterScope::Server { server, .. } => {
                let server = self.resolve(server);
                let found = self.found(&server.backend, &server.server).ok_or("No such server.")?;
                if let Some(tally) = found.tally() {
                    tally.clear();
                }
                Ok(())
            }
        }
    }

    fn frontend(&mut self, name: &str) -> Option<&mut dyn FrontendControl> {
        let admin = self.admin;
        // A frontend that was shut is gone for the runtime API, as it is for the statistics.
        let gate = admin.proxies.iter().flat_map(|p| &p.frontends).find(|g| g.name() == name && !g.is_shut())?;
        Some(self.frontend.insert(FrontendCtl(gate.clone())))
    }

    fn set_global_maxconn(&mut self, value: u32) -> Result<(), String> {
        frontends::set_global_maxconn(&self.admin.global, value)
    }

    fn set_rate_limit(&mut self, setting: RateLimit, value: u32) -> Result<(), String> {
        frontends::set_rate_limit(&self.admin.global, setting, value)
    }

    fn cli_sockets(&self) -> Vec<CliSocket> {
        // The endpoint takes requests at user level, and at admin level with the token.
        let level = if self.admin.token.is_some() { Level::Admin } else { Level::User };
        vec![CliSocket { address: self.admin.listen.clone(), level }]
    }

    fn roster(&mut self) -> Option<&mut dyn uniproxy_api::Roster> {
        Some(self)
    }

    fn certs(&mut self) -> Option<&mut dyn uniproxy_api::CertFiles> {
        Some(self)
    }

    fn ocsp(&mut self) -> Option<&mut dyn uniproxy_api::OcspFiles> {
        Some(self)
    }

    fn acme(&self) -> Option<&dyn uniproxy_api::AcmeControl> {
        self.admin.acme.as_deref().map(|a| a as &dyn uniproxy_api::AcmeControl)
    }

    fn crt_lists(&mut self) -> Option<&mut dyn uniproxy_api::CrtListFiles> {
        Some(self)
    }

    fn trust_files(&mut self) -> Option<&mut dyn uniproxy_api::TrustFiles> {
        Some(self)
    }

    fn peers(&self) -> uniproxy_api::peers::PeersState {
        crate::pages::peers_state(self.admin)
    }

    fn vrrp(&self) -> uniproxy_api::vrrp::VrrpState {
        self.admin.vrrp.as_ref().map(|read| read()).unwrap_or_default()
    }

    fn tables(&self) -> Vec<TableSummary> {
        let mut all: Vec<_> = self.admin.tables.iter().collect();
        all.sort_by_key(|(name, _)| *name);
        all.into_iter().map(|(_, t)| uniproxy_api::StickTable::summary(&TableCtl::new(t, self.admin.tables_epoch))).collect()
    }

    fn table(&mut self, name: &str) -> Option<&mut dyn uniproxy_api::StickTable> {
        let table = self.admin.tables.get(name)?;
        Some(self.table.insert(TableCtl::new(table, self.admin.tables_epoch)))
    }

    fn maps(&self, kind: uniproxy_api::MapKind) -> Vec<uniproxy_api::MapSummary> {
        lists::summaries(&self.admin.lists, kind)
    }

    fn map(&self, kind: uniproxy_api::MapKind, name: &str) -> Option<Box<dyn uniproxy_api::MapTable>> {
        lists::by_name(&self.admin.lists, kind, name)
    }

    fn env(&self) -> Vec<(String, String)> {
        std::env::vars_os().map(|(k, v)| (k.to_string_lossy().into_owned(), v.to_string_lossy().into_owned())).collect()
    }

    fn resolvers(&self) -> Vec<uniproxy_api::Resolver> {
        let servers = |r: &uniproxy_core::names::Resolver| r.servers.iter().map(|(name, c)| (name.clone(), c.all())).collect();
        self.admin.resolvers.iter().map(|r| uniproxy_api::Resolver { id: r.name.clone(), servers: servers(r) }).collect()
    }

    fn activity(&self) -> Option<Activity> {
        let overload = match overload::level() {
            overload::Level::Normal => "normal",
            overload::Level::Pressure => "pressure",
            overload::Level::Overload => "overload",
        };
        Some(Activity { threads: self.admin.threads, loop_lag_max_ms: overload::max_lag().as_millis() as u64, overload })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::collections::HashMap;
    use std::rc::Rc;
    use std::time::Instant;

    fn test_admin(token: Option<&str>) -> Admin {
        Admin {
            proxies: Vec::new(),
            maker: None,
            tables: Arc::new(HashMap::new()),
            tables_epoch: Instant::now(),
            lists: Arc::new(uniproxy_acl::lists::Lists::default()),
            certs: Arc::new(uniproxy_tls::ServedCerts::default()),
            resolvers: Vec::new(),
            token: token.map(str::to_owned),
            names: crate::HostNames::default(),
            threads: 1,
            global: uniproxy_core::gate::Global::new(1024),
            hard_maxconn: 1024,
            open_files: None,
            listen: "127.0.0.1:0".into(),
            started: Instant::now(),
            node: "test".into(),
            description: None,
            events: Arc::new(crate::NoEvents),
            peers: None,
            traces: None,
            mirrors: None,
            internal_ca: None,
            udp: None,
            vrrp: None,
            acme: None,
        }
    }

    #[test]
    fn append_bounded_caps_even_a_single_oversized_piece_on_a_line_boundary() {
        let budget = crate::budget::Budget::default();
        let mut bytes = budget.reserve(Level::Admin);
        let mut out = String::from("ok\n");
        let huge = format!("{}\nrest\n", "a".repeat(MAX_ADMIN_REPLY + 100));
        assert!(!append_bounded(&mut out, &huge, MAX_ADMIN_REPLY, &mut bytes));
        assert!(out.len() <= MAX_ADMIN_REPLY + 128, "len={}", out.len());
        assert!(out.ends_with("the rest is not run\n"));
    }

    #[test]
    fn unauthenticated_api_reply_caps_at_user_limit_while_admin_keeps_full_limit() {
        let budget = crate::budget::Budget::default();
        let mut user_bytes = budget.reserve(Level::User);
        let mut user_out = String::new();
        let chunk = format!("{}\n", "x".repeat(512 * 1024));
        let mut appends = 0;
        while append_bounded(&mut user_out, &chunk, MAX_UNAUTH_API_REPLY, &mut user_bytes) {
            appends += 1;
        }
        assert!(appends <= 4, "unauth batch must stop at {MAX_UNAUTH_API_REPLY}, got {appends}");
        assert!(user_out.len() <= MAX_UNAUTH_API_REPLY + 128);
        assert!(budget.unauth_bytes() <= MAX_UNAUTH_API_REPLY);

        let mut admin_bytes = budget.reserve(Level::Admin);
        let mut admin_out = String::new();
        assert!(append_bounded(&mut admin_out, &chunk, MAX_ADMIN_REPLY, &mut admin_bytes));
        assert_eq!(admin_out.len(), chunk.len());
    }

    #[test]
    fn a_wait_is_answered_as_the_other_commands_are() {
        let admin = test_admin(Some("t"));
        let run = |commands: &str| {
            let budget = crate::budget::Budget::default();
            uniproxy_rt::block_on(async { super::run(&admin, commands, Level::Admin, &mut budget.reserve(Level::Admin)).await })
        };
        assert_eq!(run("wait 1ms; wait 1ms srv-removable a/b; echo x"), "Done.\nFailed. No such backend.\nx\n");
        assert_eq!(
            run("set severity-output number; wait 1ms; wait 1ms be-unknown a; wait 1ms srv-removable a/b; set severity-output none; wait 1ms"),
            "[6]: Done.\n[6]: Done.\n[3]: Failed. No such backend.\nDone.\n"
        );
        let budget = crate::budget::Budget::default();
        let denied = uniproxy_rt::block_on(async { super::run(&admin, "wait 1ms; show cache; show sess", Level::User, &mut budget.reserve(Level::User)).await });
        assert_eq!(denied, "Permission denied\n".repeat(3));
    }

    #[test]
    fn batch_commands_yield_between_commands_so_other_tasks_run() {
        let admin = test_admin(None);
        let budget = crate::budget::Budget::default();
        let ticks = Rc::new(Cell::new(0usize));
        let ran = uniproxy_rt::block_on(async {
            let ticks_bg = ticks.clone();
            let done = Rc::new(Cell::new(false));
            let done_bg = done.clone();
            uniproxy_rt::spawn(async move {
                while !done_bg.get() {
                    ticks_bg.set(ticks_bg.get() + 1);
                    uniproxy_rt::yield_now().await;
                }
            });
            let batch = "show info;".repeat(20);
            let mut bytes = budget.reserve(Level::User);
            let out = run(&admin, &batch, Level::User, &mut bytes).await;
            done.set(true);
            assert!(!out.is_empty());
            ticks.get()
        });
        assert!(ran >= 10, "sibling task must run between batch commands, got {ran} ticks");
        assert_eq!(budget.total_bytes(), 0);
    }
}
