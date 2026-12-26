//! What the statistics and the runtime API see of the listeners: their counters, and the servers
//! behind them. The sites are one group, the TCP listeners another.

use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use uniproxy_stats::{Admin, BackendId, BuildError, Registry, ServerState, Snapshot};

use crate::gate::Gate;
use crate::lb::{AdminState, NameTaken, Pool, Server, ServerSpec, Stays};
use crate::sockets::Socket;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Http,
    Tcp,
}

impl Mode {
    /// As in the configuration of HAProxy.
    pub fn name(self) -> &'static str {
        match self {
            Mode::Http => "http",
            Mode::Tcp => "tcp",
        }
    }
}

/// Listeners that share a set of counters.
#[derive(Clone)]
pub struct Overview {
    pub mode: Mode,
    pub stats: Arc<Registry>,
    /// The frontends, in the order of the counters: what each accepts and whether it is on.
    pub frontends: Vec<Arc<Gate>>,
    /// Backends that have servers, in the order of the counters.
    pub backends: Vec<Backend>,
    /// The addresses of frontends that are counted one by one (HAProxy `option socket-stats`).
    pub sockets: Vec<Arc<Socket>>,
}

#[derive(Clone)]
pub struct Backend {
    pub id: BackendId,
    pub name: String,
    /// HAProxy `id` of the proxy: the `iid` of its row in `show stat`.
    pub number: u32,
    /// HAProxy `guid` of the proxy, if it has one.
    pub guid: Option<Box<str>>,
    pub pool: Arc<Pool>,
    /// Whether requests are routed to it (HAProxy `publish` / `unpublish backend`). `None` for a
    /// listener that has no routes to take them.
    pub published: Option<Arc<AtomicBool>>,
    /// What works on its traffic, for `show filter instances`.
    pub filters: Arc<[uniproxy_config::filters::Filter]>,
}

/// Gives every server of `pool` counters in `backend`.
pub fn count_servers(stats: &Registry, backend: BackendId, pool: &Pool) -> Result<(), BuildError> {
    pool.servers().iter().try_for_each(|server| count(stats, backend, server))
}

fn count(stats: &Registry, backend: BackendId, server: &Server) -> Result<(), BuildError> {
    let state = state_of(server, stats.now_ms());
    server.count_in(stats.add_server_with_guid(backend, server.name(), server.backup, state, server.guid())?);
    Ok(())
}

fn state_of(server: &Server, now_ms: u64) -> ServerState {
    let past = server.past();
    ServerState {
        id: server.id(),
        up: server.is_up(),
        stopping: server.is_stopping(),
        weight: u32::from(server.effective_weight()),
        check_failures: past.failed_checks,
        down_transitions: past.went_down,
        last_change_ms: now_ms.saturating_sub(past.unchanged_for.as_millis() as u64),
        admin: match server.admin_state() {
            AdminState::Ready => Admin::Ready,
            AdminState::Drain => Admin::Drain,
            AdminState::Maint => Admin::Maint,
        },
    }
}

/// Adds a server to `backend` while the proxy runs: see [`Pool::add`].
pub fn add_server(stats: &Registry, backend: &Backend, spec: ServerSpec) -> Result<Arc<Server>, NameTaken> {
    let server = backend.pool.add(spec)?;
    if count(stats, backend.id, &server).is_err() {
        // One of that name is just being removed.
        let _ = backend.pool.remove(&server);
        return Err(NameTaken);
    }
    Ok(server)
}

/// The largest stats-file that is read.
pub const STATS_FILE_MAX: usize = uniproxy_stats::MAX_FILE;

/// The stats-file of the counters of `overviews`, one registry after another: see
/// [`Registry::stats_file`].
pub fn stats_file(overviews: &[Overview]) -> String {
    overviews.iter().map(|o| o.stats.stats_file()).collect()
}

/// Preloads the counters that the stats-file `text` has into the registries of `overviews`. Returns
/// the warnings for the operator: see `uniproxy_stats::preload`.
pub fn preload_stats_file(text: &str, overviews: &[Overview]) -> Vec<String> {
    let registries: Vec<&Registry> = overviews.iter().map(|o| &*o.stats).collect();
    uniproxy_stats::preload(text, &registries)
}

/// Takes a server out of its pool and out of the statistics: see [`Pool::remove`].
pub fn remove_server(stats: &Registry, pool: &Pool, server: &Arc<Server>) -> Result<(), Stays> {
    pool.remove(server)?;
    if let Some(tally) = server.tally() {
        stats.remove_server(tally);
    }
    Ok(())
}

impl Overview {
    /// All counters, with the state of the servers as it is now.
    pub fn snapshot(&self) -> Snapshot {
        let now = self.stats.now_ms();
        for b in &self.backends {
            for server in b.pool.servers().iter() {
                if let Some(tally) = server.tally() {
                    tally.set_state(state_of(server, now));
                }
            }
        }
        let mut all = self.stats.snapshot(now);
        if self.mode == Mode::Http {
            self.requests_are_sessions(&mut all);
        }
        all
    }

    /// A connection to a server of HTTP serves many clients: as in HAProxy, each request is a
    /// session of its own there.
    fn requests_are_sessions(&self, all: &mut Snapshot) {
        let mut servers = all.servers.iter_mut().peekable();
        for b in &self.backends {
            let mut open = 0;
            while let Some(s) = servers.next_if(|s| s.backend == b.name) {
                let active = b.pool.server(s.id).map_or(0, |server| server.active());
                (s.traffic.sessions_total, s.traffic.sessions_current) = (s.traffic.requests_total, i64::from(active));
                open += i64::from(active);
            }
            let t = &mut all.backends[b.id.index()].traffic;
            (t.sessions_total, t.sessions_current) = (t.requests_total, open);
        }
    }
}
