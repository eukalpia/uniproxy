//! Counts what TCP listeners do.

use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use uniproxy_stats::{BackendId, FrontendId, Registry, RegistryBuilder, ServerId, ThreadStats};

use crate::gate::Gate;
use crate::lb::Pool;
use crate::overview::{Backend, CheckLayer, Mode, Overview};
use crate::pace::Way;

/// A TCP listener whose connections are counted.
pub struct Listener {
    pub name: String,
    pub pool: Arc<Pool>,
    /// The frontend the listener is accepted by.
    pub gate: Arc<Gate>,
    pub check: Option<CheckLayer>,
}

/// The counters of all TCP listeners.
pub struct Meters {
    overview: Overview,
    ids: Vec<Arc<Ids>>,
}

/// The counters of one listener.
struct Ids {
    frontend: FrontendId,
    backend: BackendId,
    servers: Vec<ServerId>,
}

impl Meters {
    pub fn new(listeners: Vec<Listener>, threads: usize) -> Result<Meters, String> {
        let mut registry = RegistryBuilder::new();
        let (mut ids, mut frontends, mut backends) = (Vec::new(), Vec::new(), Vec::new());
        for l in listeners {
            let (frontend, backend) = (registry.frontend(&l.name), registry.backend(&l.name));
            let servers: Vec<_> = l.pool.servers().iter().map(|s| registry.server(backend, s.name(), s.backup)).collect();
            ids.push(Arc::new(Ids { frontend, backend, servers: servers.clone() }));
            frontends.push(l.gate);
            backends.push(Backend { id: backend, name: l.name, pool: l.pool, servers, check: l.check });
        }
        let stats = Arc::new(registry.build(threads.max(1)).map_err(|e| format!("stats: {e}"))?);
        Ok(Meters { overview: Overview { mode: Mode::Tcp, stats, frontends, backends }, ids })
    }

    pub fn overview(&self) -> &Overview {
        &self.overview
    }

    /// The meters of all listeners for the thread `index`, which may ask for them once.
    pub fn of_thread(&self, index: usize) -> Vec<Meter> {
        let registry = &self.overview.stats;
        let stats = Rc::new(registry.thread(index).expect("each thread asks once"));
        let meter = |ids: &Arc<Ids>| Meter(Some(Rc::new(Counters { registry: registry.clone(), stats: stats.clone(), ids: ids.clone() })));
        self.ids.iter().map(meter).collect()
    }
}

/// Counts the connections of one listener on one thread. The default counts nothing.
#[derive(Clone, Default)]
pub struct Meter(Option<Rc<Counters>>);

struct Counters {
    registry: Arc<Registry>,
    stats: Rc<ThreadStats>,
    ids: Arc<Ids>,
}

impl Meter {
    /// A client has connected. It has gone when the result is dropped.
    pub fn connected(&self) -> Client {
        if let Some(c) = &self.0 {
            c.stats.frontend(c.ids.frontend).connection_opened(c.registry.now_ms());
        }
        Client(self.clone())
    }

    /// How many clients are connected, on all threads.
    pub fn connections(&self) -> u64 {
        self.0.as_ref().map_or(0, |c| c.registry.connections(c.ids.frontend))
    }

    /// Clients per second, on all threads.
    pub fn connection_rate(&self) -> Option<u64> {
        self.0.as_ref().map(|c| c.registry.connection_rate(c.ids.frontend))
    }

    /// Sessions with servers per second: of all of them, or of one.
    pub fn session_rate(&self, server: Option<usize>) -> Option<u64> {
        let c = self.0.as_ref()?;
        Some(match server {
            Some(k) => c.registry.server_rate(*c.ids.servers.get(k)?),
            None => c.registry.backend_rate(c.ids.backend),
        })
    }

    /// A rule has turned a client away.
    pub fn denied(&self) {
        if let Some(c) = &self.0 {
            c.stats.frontend(c.ids.frontend).denied();
        }
    }

    /// A client has not said what it must.
    pub fn bad_client(&self) {
        if let Some(c) = &self.0 {
            c.stats.frontend(c.ids.frontend).error();
        }
    }

    /// A server cannot be reached; whether another one is tried.
    pub fn unreachable(&self, server: usize, again: bool) {
        if let Some(c) = &self.0 {
            for b in [c.stats.backend(c.ids.backend), c.stats.server(c.ids.servers[server])] {
                b.connect_error();
                if again {
                    b.retry();
                }
            }
        }
    }

    /// A client is being served, until the result is dropped.
    pub fn session(&self, server: usize, connect: Duration) -> Session {
        if let Some(c) = &self.0 {
            for b in [c.stats.backend(c.ids.backend), c.stats.server(c.ids.servers[server])] {
                b.session_opened(c.registry.now_ms());
                b.connect_time(connect);
            }
        }
        Session { meter: self.clone(), server, since: Instant::now() }
    }
}

pub struct Client(Meter);

impl Drop for Client {
    fn drop(&mut self) {
        if let Some(c) = &self.0.0 {
            c.stats.frontend(c.ids.frontend).connection_closed();
        }
    }
}

pub struct Session {
    meter: Meter,
    server: usize,
    since: Instant,
}

impl Session {
    /// Bytes have been passed on.
    pub fn moved(&self, way: Way, n: u64) {
        let Some(c) = &self.meter.0 else { return };
        let frontend = c.stats.frontend(c.ids.frontend);
        let (backend, server) = (c.stats.backend(c.ids.backend), c.stats.server(c.ids.servers[self.server]));
        match way {
            Way::Up => {
                frontend.bytes_in(n);
                backend.bytes_in(n);
                server.bytes_in(n);
            }
            Way::Down => {
                frontend.bytes_out(n);
                backend.bytes_out(n);
                server.bytes_out(n);
            }
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if let Some(c) = &self.meter.0 {
            for b in [c.stats.backend(c.ids.backend), c.stats.server(c.ids.servers[self.server])] {
                b.session_closed();
                b.total_time(self.since.elapsed());
            }
        }
    }
}
