//! What the statistics and the runtime API see of the listeners: their counters, and the servers
//! behind them. The sites are one group, the TCP listeners another.

use std::sync::Arc;

use uniproxy_stats::{BackendId, Registry, ServerId, ServerState, Snapshot};

use crate::gate::Gate;
use crate::health::Probe;
use crate::lb::{Pool, Server};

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
}

#[derive(Clone)]
pub struct Backend {
    pub id: BackendId,
    pub name: String,
    pub pool: Arc<Pool>,
    /// The counters of each server of the pool.
    pub servers: Vec<ServerId>,
    pub check: Option<CheckLayer>,
}

/// How far a health check goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckLayer {
    /// The connection is the check.
    Four,
    /// Something is asked and the answer judged: HTTP, `tcp-check` steps, MySQL and the like.
    Seven,
}

impl CheckLayer {
    pub fn of(probe: &Probe) -> CheckLayer {
        match probe {
            Probe::Connect => CheckLayer::Four,
            _ => CheckLayer::Seven,
        }
    }
}

/// The name of server `k` of a pool in the statistics: two servers may have the same address.
pub fn server_name(server: &Server, k: usize) -> String {
    format!("{}#{k}", server.name())
}

impl Overview {
    /// All counters, with the state of the servers as it is now.
    pub fn snapshot(&self) -> Snapshot {
        let now = self.stats.now_ms();
        for (server, id) in self.backends.iter().flat_map(|b| b.pool.servers().iter().zip(&b.servers)) {
            let past = server.past();
            let state = ServerState {
                up: server.is_up(),
                weight: u32::from(server.weight()),
                check_failures: past.failed_checks,
                down_transitions: past.went_down,
                last_change_ms: now.saturating_sub(past.unchanged_for.as_millis() as u64),
            };
            self.stats.set_server(*id, state);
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
        for b in &self.backends {
            let mut open = 0;
            for (server, id) in b.pool.servers().iter().zip(&b.servers) {
                let t = &mut all.servers[id.index()].traffic;
                (t.sessions_total, t.sessions_current) = (t.requests_total, i64::from(server.active()));
                open += t.sessions_current;
            }
            let t = &mut all.backends[b.id.index()].traffic;
            (t.sessions_total, t.sessions_current) = (t.requests_total, open);
        }
    }
}
