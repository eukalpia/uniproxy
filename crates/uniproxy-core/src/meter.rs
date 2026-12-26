//! Counts what TCP listeners do.

use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use uniproxy_stats::{BackendCounters, BackendId, FrontendId, Registry, RegistryBuilder, ThreadStats};

use crate::gate::Gate;
use crate::lb::{Pool, Seat, Server};
use crate::overview::{Backend, Mode, Overview, count_servers};
use crate::pace::Way;
use crate::sockets::Socket;

/// A TCP listener whose connections are counted.
pub struct Listener {
    pub name: String,
    pub pool: Arc<Pool>,
    /// The frontend the listener is accepted by.
    pub gate: Arc<Gate>,
    /// HAProxy `id` and `guid` of the listener's proxy.
    pub number: u32,
    pub guid: Option<Box<str>>,
    /// The routes, in the order of the rules: each is counted as a backend of its own.
    pub routes: Vec<RouteListener>,
    /// The filters at work, which its routes share.
    pub filters: Arc<[uniproxy_config::filters::Filter]>,
    /// Its address, if that is counted by itself.
    pub socket: Option<Arc<Socket>>,
}

/// A route of a listener, as a backend of the statistics: named `<listener>/<route>`.
pub struct RouteListener {
    pub name: String,
    pub pool: Arc<Pool>,
    pub number: u32,
    pub guid: Option<Box<str>>,
}

/// The counters of all TCP listeners.
pub struct Meters {
    overview: Overview,
    ids: Vec<Arc<Ids>>,
    /// Per listener, the ids of its routes.
    routes: Vec<Vec<Arc<Ids>>>,
}

/// The counters of one listener.
struct Ids {
    frontend: FrontendId,
    backend: BackendId,
}

impl Meter {
    /// The meter of the pool `index`: 0 is the listener's own, the others are its routes in the
    /// order of the rules. Without routes it is always `self`.
    pub fn pool(&self, index: usize) -> &Meter {
        match &self.0 {
            Some(c) if index > 0 => c.routes.get(index - 1).unwrap_or(self),
            _ => self,
        }
    }
}

impl Meters {
    pub fn new(listeners: Vec<Listener>, threads: usize) -> Result<Meters, String> {
        let mut registry = RegistryBuilder::new();
        let (mut ids, mut frontends, mut backends) = (Vec::new(), Vec::new(), Vec::new());
        // Per listener: its ids, and the ids of each route, which share the listener's frontend.
        let (mut route_ids, mut sockets) = (Vec::new(), Vec::new());
        for l in listeners {
            let (frontend, backend) = (registry.frontend(&l.name), registry.backend(&l.name));
            if let Some(guid) = &l.guid {
                registry.frontend_guid(frontend, &**guid);
                registry.backend_guid(backend, &**guid);
            }
            ids.push(Arc::new(Ids { frontend, backend }));
            // The listener's backend first, then its routes in their order (as the overview lists them).
            frontends.push(l.gate);
            sockets.extend(l.socket);
            backends.push(Backend { id: backend, name: l.name.clone(), number: l.number, guid: l.guid, pool: l.pool, published: None, filters: l.filters.clone() });
            let mut of_routes = Vec::with_capacity(l.routes.len());
            for r in l.routes {
                let name = format!("{}/{}", l.name, r.name);
                let route_backend = registry.backend(&name);
                if let Some(guid) = &r.guid {
                    registry.backend_guid(route_backend, &**guid);
                }
                of_routes.push(Arc::new(Ids { frontend, backend: route_backend }));
                backends.push(Backend { id: route_backend, name, number: r.number, guid: r.guid, pool: r.pool, published: None, filters: l.filters.clone() });
            }
            route_ids.push(of_routes);
        }
        let failed = |e| format!("stats: {e}");
        let stats = Arc::new(registry.build(threads.max(1)).map_err(failed)?);
        backends.iter().try_for_each(|b| count_servers(&stats, b.id, &b.pool)).map_err(failed)?;
        let routes = route_ids.into_iter().collect();
        Ok(Meters { overview: Overview { mode: Mode::Tcp, stats, frontends, backends, sockets }, ids, routes })
    }

    pub fn overview(&self) -> &Overview {
        &self.overview
    }

    /// The meters of all listeners for the thread `index`, which may ask for them once.
    pub fn of_thread(&self, index: usize) -> Vec<Meter> {
        let registry = &self.overview.stats;
        let stats = Rc::new(registry.thread(index).expect("each thread asks once"));
        let meter = |ids: &Arc<Ids>, routes: &[Arc<Ids>]| {
            let of_route = |ids: &Arc<Ids>| Meter(Some(Rc::new(Counters { registry: registry.clone(), stats: stats.clone(), ids: ids.clone(), routes: Vec::new() })));
            let routes = routes.iter().map(of_route).collect();
            Meter(Some(Rc::new(Counters { registry: registry.clone(), stats: stats.clone(), ids: ids.clone(), routes })))
        };
        self.ids.iter().zip(&self.routes).map(|(ids, routes)| meter(ids, routes)).collect()
    }
}

/// Counts the connections of one listener on one thread. The default counts nothing.
#[derive(Clone, Default)]
pub struct Meter(Option<Rc<Counters>>);

struct Counters {
    registry: Arc<Registry>,
    stats: Rc<ThreadStats>,
    ids: Arc<Ids>,
    /// The meters of the routes, in the order of the rules. Their sessions go to their own backend;
    /// the connections of the listener go to the listener's frontend in all of them.
    routes: Vec<Meter>,
}

impl Counters {
    /// Those of the backend and those of `server`.
    fn of_both<'a>(&'a self, server: &'a Server) -> impl Iterator<Item = BackendCounters<'a>> {
        let of_server = server.tally().map(|tally| self.stats.server(tally));
        std::iter::once(self.stats.backend(self.ids.backend)).chain(of_server)
    }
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
    pub fn session_rate(&self, server: Option<&Server>) -> Option<u64> {
        let c = self.0.as_ref()?;
        Some(match server {
            Some(server) => c.registry.server_rate(server.tally()?),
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
    pub fn unreachable(&self, server: &Server, again: bool) {
        if let Some(c) = &self.0 {
            for b in c.of_both(server) {
                b.connect_error();
                if again {
                    b.retry();
                }
            }
        }
    }

    /// A client has left before it was served; `server` is the one it would have got.
    pub fn abandoned(&self, server: Option<&Server>) {
        if let Some(c) = &self.0 {
            c.stats.backend(c.ids.backend).client_abort();
            if let Some(tally) = server.and_then(Server::tally) {
                c.stats.server(tally).client_abort();
            }
        }
    }

    /// A client is being served, until the result is dropped.
    pub fn session(&self, server: &Seat, connect: Duration) -> Session {
        if let Some(c) = &self.0 {
            for b in c.of_both(server) {
                b.session_opened(c.registry.now_ms());
                b.connect_time(connect);
            }
        }
        Session { meter: self.clone(), server: server.clone(), since: Instant::now() }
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
    server: Seat,
    since: Instant,
}

impl Session {
    /// Bytes have been passed on.
    pub fn moved(&self, way: Way, n: u64) {
        let Some(c) = &self.meter.0 else { return };
        let frontend = c.stats.frontend(c.ids.frontend);
        match way {
            Way::Up => {
                frontend.bytes_in(n);
                c.of_both(&self.server).for_each(|b| b.bytes_in(n));
            }
            Way::Down => {
                frontend.bytes_out(n);
                c.of_both(&self.server).for_each(|b| b.bytes_out(n));
            }
        }
    }
}

impl Session {
    /// The connection of the client has broken, or else that of the server.
    pub fn broken(&self, by_client: bool) {
        if let Some(c) = &self.meter.0 {
            c.of_both(&self.server).for_each(|b| if by_client { b.client_abort() } else { b.server_abort() });
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if let Some(c) = &self.meter.0 {
            for b in c.of_both(&self.server) {
                b.session_closed();
                b.total_time(self.since.elapsed());
            }
        }
    }
}
