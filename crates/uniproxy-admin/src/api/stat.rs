//! The rows of `show stat`.

use std::collections::HashMap;
use std::sync::Arc;

use uniproxy_api::{ProxyKind, StatRow};
use uniproxy_core::gate::Gate;
use uniproxy_addr::Addr;
use uniproxy_core::lb::{AdminState, Algo, Pool, Server};
use uniproxy_core::overview::{Backend, Mode, Overview};
use uniproxy_core::sockets::Socket;
use uniproxy_stats::{BackendStats, FrontendStats, ServerStats, Traffic};

use super::server_status;

const RESPONSES: [&str; 6] = ["hrsp_1xx", "hrsp_2xx", "hrsp_3xx", "hrsp_4xx", "hrsp_5xx", "hrsp_other"];

pub(super) fn rows(proxies: &[Overview]) -> Vec<StatRow> {
    let mut rows = Vec::new();
    each(proxies, &mut |row| rows.push(row));
    rows
}

/// Calls `put` with each row. There may be tens of thousands: who only writes them down needs no
/// room for all.
pub(crate) fn each(proxies: &[Overview], put: &mut dyn FnMut(StatRow)) {
    // The backend of a tracked server is named by its pool.
    let pools = proxies.iter().flat_map(|p| p.backends.iter().map(|b| (b.name.clone(), b.pool.clone()))).collect();
    // What has no number of its own comes after those that have.
    let counted = proxies.iter().flat_map(|p| &p.backends).map(|b| b.number as usize).max().unwrap_or(0);
    let mut out = Out { put, mode: Mode::Http, iid: 0, counted, pools };
    for p in proxies {
        out.mode = p.mode;
        let snap = p.snapshot();
        // A listener with servers of its own is one proxy, as `listen` in HAProxy.
        let numbers: HashMap<&str, u32> = p.backends.iter().map(|b| (b.name.as_str(), b.number)).collect();
        for (f, gate) in snap.frontends.iter().zip(&p.frontends) {
            if gate.is_shut() {
                continue;
            }
            out.iid = match numbers.get(f.name.as_str()) {
                Some(number) => *number as usize,
                None => {
                    out.counted += 1;
                    out.counted
                }
            };
            out.frontend(f, gate);
            p.sockets.iter().filter(|s| s.frontend == f.name).for_each(|s| out.socket(s, f, gate));
        }
        let mut with_servers = p.backends.iter().peekable();
        // They come backend by backend.
        let mut servers = snap.servers.iter().peekable();
        for (i, b) in snap.backends.iter().enumerate() {
            let live = with_servers.next_if(|l| l.id.index() == i);
            // A backend's row is numbered with the proxy's `id`, as HAProxy; one without a live
            // pool is numbered in turn.
            out.iid = match live {
                Some(l) => l.number as usize,
                None => {
                    out.counted += 1;
                    out.counted
                }
            };
            while let Some(s) = servers.next_if(|s| s.backend == b.name) {
                out.server(s, live);
            }
            out.backend(b, live);
        }
    }
}

/// The frontend whose `iid` is `number`.
pub(crate) fn frontend_of(proxies: &[Overview], number: u32) -> Option<String> {
    let (number, mut found) = (number.to_string(), None);
    each(proxies, &mut |row| {
        if row.get("iid") == Some(number.as_str()) && row.get("svname") == Some("FRONTEND") {
            found = row.get("pxname").map(str::to_owned);
        }
    });
    found
}

struct Out<'p> {
    put: &'p mut dyn FnMut(StatRow),
    mode: Mode,
    /// The number of the proxy that is written now.
    iid: usize,
    /// Rows numbered in turn: frontends, and backends that have no pool.
    counted: usize,
    /// The backends by name, with their pools.
    pools: Vec<(String, Arc<Pool>)>,
}

impl Out<'_> {
    fn row(&self, kind: ProxyKind, proxy: &str, name: &str, id: usize) -> StatRow {
        let number = match kind {
            ProxyKind::Frontend => "0",
            ProxyKind::Backend => "1",
            ProxyKind::Listener => "3",
            _ => "2",
        };
        let mut r = StatRow::new(kind);
        r.set("pxname", proxy);
        r.set("svname", name);
        r.set("pid", "1");
        r.set("iid", self.iid.to_string());
        r.set("sid", id.to_string());
        r.set("type", number);
        r.set("mode", self.mode.name());
        r
    }

    fn frontend(&mut self, f: &FrontendStats, gate: &Gate) {
        let mut r = self.row(ProxyKind::Frontend, &f.name, "FRONTEND", 0);
        r.set("scur", f.connections_current.to_string());
        r.set("smax", f.connections_max.to_string());
        r.set("rate_max", f.connections_rate_max.to_string());
        r.set("stot", f.connections_total.to_string());
        r.set("slim", gate.max_connections().to_string());
        bytes(&mut r, f.bytes_in, f.bytes_out);
        r.set("dreq", f.denied.to_string());
        r.set("ereq", f.errors.to_string());
        r.set("status", if gate.enabled() { "OPEN" } else { "STOP" });
        r.set("rate", f.connections_rate.to_string());
        r.set("rate_lim", gate.max_per_second().to_string());
        // Each connection of a client is one session.
        r.set("conn_rate", f.connections_rate.to_string());
        r.set("conn_rate_max", f.connections_rate_max.to_string());
        r.set("conn_tot", f.connections_total.to_string());
        if self.mode == Mode::Http {
            r.set("req_rate", f.requests_rate.to_string());
            r.set("req_tot", f.requests_total.to_string());
            responses(&mut r, &f.responses);
        }
        (self.put)(r);
    }

    /// `option socket-stats`: an address of a frontend by itself.
    fn socket(&mut self, s: &Socket, f: &FrontendStats, gate: &Gate) {
        let seen = s.seen(f);
        let mut r = self.row(ProxyKind::Listener, &f.name, &s.name, s.number as usize);
        r.set("scur", seen.open.to_string());
        r.set("smax", seen.most.to_string());
        r.set("slim", gate.max_connections().to_string());
        r.set("stot", seen.total.to_string());
        r.set("bin", seen.bytes_in.to_string());
        r.set("bout", seen.bytes_out.to_string());
        r.set("dreq", seen.denied.to_string());
        r.set("ereq", seen.errors.to_string());
        r.set("status", if gate.enabled() { "OPEN" } else { "WAITING" });
        r.set("addr", s.address.to_string());
        (self.put)(r);
    }

    fn server(&mut self, s: &ServerStats, live: Option<&Backend>) {
        let live = live.and_then(|b| b.pool.server(s.id));
        let mut r = self.row(ProxyKind::Server, &s.backend, &s.name, s.id as usize);
        self.traffic(&mut r, &s.traffic);
        r.set("weight", s.weight.to_string());
        r.set("act", if s.backup { "0" } else { "1" });
        r.set("bck", if s.backup { "1" } else { "0" });
        r.set("chkfail", s.check_failures.to_string());
        r.set("chkdown", s.down_transitions.to_string());
        r.set("lastchg", s.last_change_secs.to_string());
        match &live {
            Some(server) => self.of_live(&mut r, server),
            None => r.set("status", s.status()),
        }
        (self.put)(r);
    }

    /// What the counters of a server do not say.
    fn of_live(&self, r: &mut StatRow, server: &Arc<Server>) {
        r.set("status", server_status::of(server, self.via(server).as_deref()));
        r.set("qcur", server.queued().to_string());
        r.set("qmax", server.queued_most().to_string());
        r.set("uweight", server.weight().to_string());
        r.set("used_conn_cur", server.active().to_string());
        for (name, limit) in [("slim", server.max_connections()), ("qlimit", server.max_queued())] {
            if limit > 0 {
                r.set(name, limit.to_string());
            }
        }
        if let Some(percent) = server.slowstart_percent().filter(|_| server.is_up() && server.admin_state() == AdminState::Ready) {
            r.set("throttle", percent.to_string());
        }
        if server.is_tracking()
            && let Some(tracked) = self.via(server)
        {
            r.set("tracked", tracked);
        }
        if let Some(check) = server_status::check(server) {
            r.set("check_status", check.word);
            r.set("check_desc", check.about);
            r.set("check_rise", check.rise.to_string());
            r.set("check_fall", check.fall.to_string());
            r.set("check_health", check.health.to_string());
        }
        r.set("addr", match server.addr() {
            Addr::Ip(_) if !server.is_placed() => String::new(),
            Addr::Ip(a) => a.to_string(),
            Addr::Unix(_) => "unix".to_owned(),
        });
        if let Some(cookie) = server.cookie_id() {
            r.set("cookie", String::from_utf8_lossy(&cookie).into_owned());
        }
    }

    /// `proxy/server` of the server that `server` tracks, for `MAINT (via ...)`.
    fn via(&self, server: &Server) -> Option<String> {
        let target = server.tracked_server()?;
        let pool = target.pool()?;
        let (backend, _) = self.pools.iter().find(|(_, p)| Arc::ptr_eq(p, &pool))?;
        Some(format!("{backend}/{}", target.name()))
    }

    fn backend(&mut self, b: &BackendStats, live: Option<&Backend>) {
        let mut r = self.row(ProxyKind::Backend, &b.name, "BACKEND", 0);
        self.traffic(&mut r, &b.traffic);
        // As HAProxy: an unpublished backend says so after its state.
        let unpublished = live.and_then(|l| l.published.as_ref()).is_some_and(|p| !p.load(std::sync::atomic::Ordering::Relaxed));
        let state = if b.is_up() { "UP" } else { "DOWN" };
        r.set("status", if unpublished { format!("{state} (UNPUB)") } else { state.to_owned() });
        r.set("weight", b.weight.to_string());
        r.set("act", b.servers_active.to_string());
        r.set("bck", b.servers_backup.to_string());
        // (HAProxy gives them without a meaning, to its exporter alone.)
        for name in ["agg_server_status", "agg_server_check_status", "agg_check_status"] {
            r.set(name, "0");
        }
        if let Some(l) = live {
            r.set("qcur", l.pool.queued().to_string());
            r.set("qmax", l.pool.queued_most().to_string());
            r.set("algo", algorithm(l.pool.algo()));
            let servers = l.pool.servers();
            let usable = |backup: bool| servers.iter().filter(move |s| s.backup == backup && s.usable()).map(|s| u32::from(s.weight()));
            let active: u32 = usable(false).sum();
            r.set("uweight", if active > 0 { active } else { usable(true).sum() }.to_string());
        }
        (self.put)(r);
    }

    fn traffic(&self, r: &mut StatRow, t: &Traffic) {
        r.set("scur", t.sessions_current.to_string());
        r.set("smax", t.sessions_max.to_string());
        r.set("rate_max", t.requests_rate_max.to_string());
        r.set("stot", t.sessions_total.to_string());
        // Every session went through the balancer once, so lbtot is the session count here.
        r.set("lbtot", t.sessions_total.to_string());
        bytes(r, t.bytes_in, t.bytes_out);
        r.set("rate", t.requests_rate.to_string());
        r.set("econ", t.connect_errors.to_string());
        r.set("eresp", t.response_errors.to_string());
        r.set("cli_abrt", t.client_aborts.to_string());
        r.set("srv_abrt", t.server_aborts.to_string());
        r.set("wretr", t.retries.to_string());
        if self.mode == Mode::Http {
            r.set("req_tot", t.requests_total.to_string());
            responses(r, &t.responses);
        }
        for (name, times) in [("ctime", &t.connect_time), ("rtime", &t.response_time), ("ttime", &t.total_time)] {
            if let Some(d) = times.mean() {
                r.set(name, d.as_millis().to_string());
            }
        }
    }
}

fn responses(r: &mut StatRow, counts: &[u64; 6]) {
    for (name, n) in RESPONSES.iter().zip(counts) {
        r.set(name, n.to_string());
    }
}

/// Bytes of requests as they came from the clients, and of responses as they went to them.
fn bytes(r: &mut StatRow, requests: u64, responses: u64) {
    for (name, n) in [("bin", requests), ("reqbin", requests), ("bout", responses), ("resbout", responses)] {
        r.set(name, n.to_string());
    }
}

/// `backend_lb_algo_str`. What the key of a hash is taken from is not known here.
fn algorithm(algo: Algo) -> &'static str {
    match algo {
        Algo::RoundRobin => "roundrobin",
        Algo::LeastConn => "leastconn",
        Algo::Random | Algo::RandomDraws(_) => "random",
        Algo::Source => "source",
        Algo::First => "first",
        Algo::Hash => "hash",
    }
}
