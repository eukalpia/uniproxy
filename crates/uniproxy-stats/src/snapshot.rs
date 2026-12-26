//! On-demand aggregation: sums the copies of all threads into plain values.
//!
//! [`Registry::snapshot`] is the only place that reads the copies of other threads. It
//! runs on the stats page or scrape path, never on the hot path. The renderers
//! (Prometheus, JSON, CSV) live in their own modules and consume [`Snapshot`].

use crate::block::{Block, unpack_most};
use crate::hist::Histogram;
use crate::layout::{Layout, be, fe};
use crate::rate::{self, PERIOD_MS};
use crate::registry::{BackendId, FrontendId, Registry};
use crate::tally::{Admin, ServerState, Tally};

/// Number of HTTP response classes: 1xx, 2xx, 3xx, 4xx, 5xx, other.
pub const HTTP_CLASSES: usize = 6;

/// Aggregated frontend counters.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FrontendStats {
    /// Frontend name.
    pub name: String,
    /// Connections accepted.
    pub connections_total: u64,
    /// Connections open now.
    pub connections_current: i64,
    /// Most connections open at once: the sum of each thread's most. At least the true most.
    pub connections_max: u64,
    /// The most connections per second: the sum of each thread's most.
    pub connections_rate_max: u64,
    /// Requests received.
    pub requests_total: u64,
    /// Bytes received from clients.
    pub bytes_in: u64,
    /// Bytes sent to clients.
    pub bytes_out: u64,
    /// Responses per class: 1xx, 2xx, 3xx, 4xx, 5xx, other.
    pub responses: [u64; HTTP_CLASSES],
    /// Requests refused by a rule.
    pub denied: u64,
    /// Requests that failed to parse or were aborted.
    pub errors: u64,
    /// Connections per second over the last second.
    pub connections_rate: u64,
    /// Requests per second over the last second.
    pub requests_rate: u64,
}

/// Aggregated traffic counters and timings, shared by backends and servers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Traffic {
    /// Sessions started.
    pub sessions_total: u64,
    /// Sessions open now.
    pub sessions_current: i64,
    /// Most sessions open at once: the sum of each thread's most. At least the true most.
    pub sessions_max: u64,
    /// The most requests per second: the sum of each thread's most.
    pub requests_rate_max: u64,
    /// Requests forwarded.
    pub requests_total: u64,
    /// Request bytes received from clients.
    pub bytes_in: u64,
    /// Response bytes sent to clients.
    pub bytes_out: u64,
    /// Responses per class: 1xx, 2xx, 3xx, 4xx, 5xx, other.
    pub responses: [u64; HTTP_CLASSES],
    /// Failed connection attempts.
    pub connect_errors: u64,
    /// Failed responses.
    pub response_errors: u64,
    /// Given up by the client.
    pub client_aborts: u64,
    /// Broken off by the server.
    pub server_aborts: u64,
    /// Retried connections.
    pub retries: u64,
    /// Requests (of a TCP listener: sessions) per second over the last second.
    pub requests_rate: u64,
    /// Time to connect.
    pub connect_time: Histogram,
    /// Time from request to first response byte.
    pub response_time: Histogram,
    /// Total time of a request or session.
    pub total_time: Histogram,
}

/// Aggregated backend counters.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BackendStats {
    /// Backend name.
    pub name: String,
    /// Number of servers in the backend.
    pub servers: u32,
    /// Number of servers that are up and not in maintenance.
    pub servers_up: u32,
    /// Non-backup servers that the balancer may choose (HAProxy's `act`).
    pub servers_active: u32,
    /// Backup servers that it may choose (HAProxy's `bck`).
    pub servers_backup: u32,
    /// Total effective weight (HAProxy's `weight`) of the active servers, or of the backup servers
    /// when there is no active one.
    pub weight: u64,
    /// Traffic counters.
    pub traffic: Traffic,
}

impl BackendStats {
    /// `true` when a server can take requests, or when the backend needs none (a redirect).
    pub fn is_up(&self) -> bool {
        self.servers == 0 || self.weight > 0
    }
}

/// Aggregated server counters and health state.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServerStats {
    /// Name of the owning backend.
    pub backend: String,
    /// Its number in the backend.
    pub id: u32,
    /// Server name.
    pub name: String,
    /// Up according to the health checker.
    pub up: bool,
    /// The administrative state: MAINT and DRAIN show as the status.
    pub admin: Admin,
    /// Up, but for no new clients.
    pub stopping: bool,
    /// Effective weight.
    pub weight: u32,
    /// Declared as a backup server.
    pub backup: bool,
    /// Failed health checks.
    pub check_failures: u64,
    /// Up-to-down transitions.
    pub down_transitions: u64,
    /// Seconds since the last up/down change (or since the registry was built).
    pub last_change_secs: u64,
    /// Traffic counters.
    pub traffic: Traffic,
}

impl ServerStats {
    /// Whether the balancer may choose it (HAProxy `srv_currently_usable`).
    pub fn is_usable(&self) -> bool {
        self.up && self.admin == Admin::Ready && !self.stopping && self.weight > 0
    }

    /// Status word as HAProxy reports it (`MAINT`, `NOLB`, `DRAIN`, `UP`, or `DOWN`).
    /// `MAINT` takes precedence over health checks; `NOLB` and `DRAIN` apply while the server is up.
    pub fn status(&self) -> &'static str {
        match self.admin {
            Admin::Maint => "MAINT",
            _ if self.up && self.stopping => "NOLB",
            Admin::Drain if self.up => "DRAIN",
            _ if self.up => "UP",
            _ => "DOWN",
        }
    }
}

/// A consistent-enough copy of all statistics at one moment. Owned and `Send`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Snapshot {
    /// The `now_ms` the snapshot was taken with.
    pub taken_at_ms: u64,
    /// Threads whose counters were summed.
    pub threads: usize,
    /// Frontends in declaration order.
    pub frontends: Vec<FrontendStats>,
    /// Backends in declaration order.
    pub backends: Vec<BackendStats>,
    /// The servers of each backend, in the order of the backends.
    pub servers: Vec<ServerStats>,
}

impl Snapshot {
    /// Adds the statistics of other listeners of this process.
    pub fn append(&mut self, other: Snapshot) {
        self.taken_at_ms = self.taken_at_ms.max(other.taken_at_ms);
        self.threads = self.threads.max(other.threads);
        self.frontends.extend(other.frontends);
        self.backends.extend(other.backends);
        self.servers.extend(other.servers);
    }
}

/// Sums the slots of a block across the threads.
struct Reader<'a> {
    block: &'a Block,
    now_ms: u64,
}

impl Reader<'_> {
    /// A cumulative counter: the sum since it was last cleared.
    fn sum(&self, slot: usize) -> u64 {
        self.block.since_cleared(slot)
    }

    fn gauge(&self, slot: usize) -> i64 {
        // Wrapping sum of per-thread values, reinterpreted as the signed total. Not cleared.
        self.block.sum(slot) as i64
    }

    /// A maximum over the threads: each one's, or what `now` says of it when its maximum is from
    /// an earlier clear.
    fn kept(&self, max: usize, now: impl Fn(usize) -> u64) -> u64 {
        let clears = self.block.clears();
        let of_thread = |t: usize| {
            let copy = self.block.copy_of(t);
            let (kept, most) = unpack_most(self.block.read(copy + max));
            if kept == clears { u64::from(most) } else { now(copy) }
        };
        (0..self.block.threads()).map(of_thread).sum()
    }

    /// The most open at once.
    fn most(&self, max: usize, gauge: usize) -> u64 {
        self.kept(max, |copy| (self.block.read(copy + gauge) as i64).max(0) as u64)
    }

    /// The most per second of the window at `at`.
    fn rate_most(&self, at: usize) -> u64 {
        self.kept(at + 3, |copy| rate::total(self.block, copy + at, self.now_ms) / PERIOD_MS)
    }

    /// Events per second over the window at `slot`, all threads.
    fn rate(&self, slot: usize) -> u64 {
        let total = self.block.each(slot).fold(0u64, |sum, at| sum.saturating_add(rate::total(self.block, at, self.now_ms)));
        total / PERIOD_MS
    }

    fn histogram(&self, base: usize) -> Histogram {
        Histogram::from_slots(|k| self.sum(base + k))
    }

    fn responses(&self, base: usize) -> [u64; HTTP_CLASSES] {
        std::array::from_fn(|k| self.sum(base + k))
    }

    fn traffic(&self, base: usize) -> Traffic {
        Traffic {
            sessions_total: self.sum(base + be::SESSIONS_TOTAL),
            sessions_current: self.gauge(base + be::SESSIONS_CURRENT),
            sessions_max: self.most(base + be::SESSIONS_MAX, base + be::SESSIONS_CURRENT),
            requests_total: self.sum(base + be::REQUESTS_TOTAL),
            bytes_in: self.sum(base + be::BYTES_IN),
            bytes_out: self.sum(base + be::BYTES_OUT),
            responses: self.responses(base + be::RESPONSES),
            connect_errors: self.sum(base + be::CONNECT_ERRORS),
            response_errors: self.sum(base + be::RESPONSE_ERRORS),
            client_aborts: self.sum(base + be::CLIENT_ABORTS),
            server_aborts: self.sum(base + be::SERVER_ABORTS),
            retries: self.sum(base + be::RETRIES),
            requests_rate: self.rate(base + be::REQ_RATE),
            requests_rate_max: self.rate_most(base + be::REQ_RATE),
            connect_time: self.histogram(base + be::CONNECT_HIST),
            response_time: self.histogram(base + be::RESPONSE_HIST),
            total_time: self.histogram(base + be::TOTAL_HIST),
        }
    }
}

impl Registry {
    fn reader(&self, now_ms: u64) -> Reader<'_> {
        Reader { block: &self.block, now_ms }
    }

    /// Connections of `frontend` per second, over the last second, on all threads.
    pub fn connection_rate(&self, frontend: FrontendId) -> u64 {
        self.reader(self.now_ms()).rate(self.layout().frontend_base(frontend.index()) + fe::CONN_RATE)
    }

    /// Requests of `frontend` per second.
    pub fn request_rate(&self, frontend: FrontendId) -> u64 {
        self.reader(self.now_ms()).rate(self.layout().frontend_base(frontend.index()) + fe::REQ_RATE)
    }

    /// Requests, or sessions, of `backend` per second.
    pub fn backend_rate(&self, backend: BackendId) -> u64 {
        self.reader(self.now_ms()).rate(self.layout().backend_base(backend.index()) + be::REQ_RATE)
    }

    /// Requests, or sessions, of `server` per second.
    pub fn server_rate(&self, server: &Tally) -> u64 {
        Reader { block: &server.block, now_ms: self.now_ms() }.rate(be::REQ_RATE)
    }

    /// How many connections of `frontend` are open.
    pub fn connections(&self, frontend: FrontendId) -> u64 {
        let r = self.reader(0);
        // A thread closes only what it has opened, but may do it between two reads of ours.
        r.gauge(self.layout().frontend_base(frontend.index()) + fe::CONNECTIONS_CURRENT).max(0) as u64
    }

    /// Sums the counters of all threads into a [`Snapshot`].
    ///
    /// `now_ms` is the caller's clock, usually [`Registry::now_ms`]. It sets the
    /// rate windows and the "seconds since last change" values.
    ///
    /// Each counter is read with `Relaxed` ordering, so a snapshot taken during
    /// writes is not an atomic cut across counters. Every counter in it is,
    /// however, monotonic across successive snapshots.
    pub fn snapshot(&self, now_ms: u64) -> Snapshot {
        let layout: Layout = self.layout();
        let r = self.reader(now_ms);

        let frontends = self
            .frontend_names
            .iter()
            .enumerate()
            .map(|(i, name)| {
                let base = layout.frontend_base(i);
                FrontendStats {
                    name: name.clone(),
                    connections_total: r.sum(base + fe::CONNECTIONS_TOTAL),
                    connections_current: r.gauge(base + fe::CONNECTIONS_CURRENT),
                    connections_max: r.most(base + fe::CONNECTIONS_MAX, base + fe::CONNECTIONS_CURRENT),
                    requests_total: r.sum(base + fe::REQUESTS_TOTAL),
                    bytes_in: r.sum(base + fe::BYTES_IN),
                    bytes_out: r.sum(base + fe::BYTES_OUT),
                    responses: r.responses(base + fe::RESPONSES),
                    denied: r.sum(base + fe::DENIED),
                    errors: r.sum(base + fe::ERRORS),
                    connections_rate: r.rate(base + fe::CONN_RATE),
                    connections_rate_max: r.rate_most(base + fe::CONN_RATE),
                    requests_rate: r.rate(base + fe::REQ_RATE),
                }
            })
            .collect();

        let tallies: Vec<_> = self.servers().iter().flatten().cloned().collect();
        let servers: Vec<ServerStats> = tallies
            .iter()
            .map(|tally| {
                let ServerState { id, up, stopping, weight, check_failures, down_transitions, last_change_ms, admin } = tally.state();
                ServerStats {
                    backend: self.backend_names[tally.backend.index()].clone(),
                    id,
                    name: tally.name.clone(),
                    up,
                    admin,
                    stopping,
                    weight,
                    backup: tally.backup,
                    check_failures,
                    down_transitions,
                    last_change_secs: now_ms.saturating_sub(last_change_ms) / 1_000,
                    traffic: Reader { block: &tally.block, now_ms }.traffic(0),
                }
            })
            .collect();

        // One pass over the servers gives every backend its counts.
        #[derive(Clone, Copy, Default)]
        struct Agg {
            count: u32,
            up: u32,
            active: u32,
            backup: u32,
            active_weight: u64,
            backup_weight: u64,
        }
        let mut agg = vec![Agg::default(); self.backend_names.len()];
        for (s, tally) in servers.iter().zip(&tallies) {
            let a = &mut agg[tally.backend.index()];
            a.count += 1;
            a.up += u32::from(s.up && s.admin != Admin::Maint);
            if s.is_usable() {
                let w = u64::from(s.weight);
                if s.backup {
                    a.backup += 1;
                    a.backup_weight += w;
                } else {
                    a.active += 1;
                    a.active_weight += w;
                }
            }
        }
        let backends = self
            .backend_names
            .iter()
            .enumerate()
            .map(|(i, name)| {
                let a = agg[i];
                BackendStats {
                    name: name.clone(),
                    servers: a.count,
                    servers_up: a.up,
                    servers_active: a.active,
                    servers_backup: a.backup,
                    weight: if a.active > 0 {
                        a.active_weight
                    } else {
                        a.backup_weight
                    },
                    traffic: r.traffic(layout.backend_base(i)),
                }
            })
            .collect();

        Snapshot {
            taken_at_ms: now_ms,
            threads: self.threads(),
            frontends,
            backends,
            servers,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::RegistryBuilder;

    #[test]
    fn empty_registry_snapshot_is_empty_and_zero() {
        let mut b = RegistryBuilder::new();
        b.frontend("only");
        let reg = b.build(3).expect("registry");
        let snap = reg.snapshot(0);
        assert_eq!(snap.threads, 3);
        assert_eq!(snap.frontends.len(), 1);
        assert_eq!(
            snap.frontends[0],
            FrontendStats {
                name: "only".into(),
                ..Default::default()
            }
        );
        assert!(snap.backends.is_empty());
        assert!(snap.servers.is_empty());
    }

    #[test]
    fn backend_counts_its_servers() {
        let mut b = RegistryBuilder::new();
        let be = b.backend("pool");
        let reg = b.build(1).expect("registry");
        reg.add_server(be, "a", false, ServerState { up: false, last_change_ms: 1, ..ServerState::default() }).unwrap();
        reg.add_server(be, "b", true, ServerState::default()).unwrap();
        let snap = reg.snapshot(2);
        assert_eq!(snap.backends[0].servers, 2);
        assert_eq!(snap.backends[0].servers_up, 1);
        assert!(snap.backends[0].is_up());
        assert!(snap.servers[1].backup);
    }
}
