//! The rows of `show stat`.

use std::sync::Arc;

use uniproxy_api::{ProxyKind, StatRow};
use uniproxy_core::gate::Gate;
use uniproxy_core::lb::{AdminState, Pool, Server};
use uniproxy_core::overview::{Backend, Mode, Overview};
use uniproxy_core::sockets::Socket;
use uniproxy_stats::{BackendStats, FrontendStats, ServerStats, Traffic};

use super::servers::check_of;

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
        for (f, gate) in snap.frontends.iter().zip(&p.frontends) {
            if gate.is_shut() {
                continue;
            }
            out.counted += 1;
            out.iid = out.counted;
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
        r.set("bin", f.bytes_in.to_string());
        r.set("bout", f.bytes_out.to_string());
        r.set("dreq", f.denied.to_string());
        r.set("ereq", f.errors.to_string());
        r.set("status", if gate.enabled() { "OPEN" } else { "STOP" });
        r.set("rate", f.connections_rate.to_string());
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
        let admin = live.as_ref().map(|server| server.admin_state());
        let via = live.as_ref().filter(|server| server.inherits_maint()).and_then(|server| self.via(server));
        r.set("status", server_status(admin, s.up, s.stopping, via));
        if let Some(server) = &live {
            r.set("qmax", server.queued_most().to_string());
        }
        r.set("weight", s.weight.to_string());
        r.set("act", if s.backup { "0" } else { "1" });
        r.set("bck", if s.backup { "1" } else { "0" });
        r.set("chkfail", s.check_failures.to_string());
        r.set("chkdown", s.down_transitions.to_string());
        r.set("lastchg", s.last_change_secs.to_string());
        if let Some((status, _)) = live.and_then(|server| check_of(&server)) {
            r.set("check_status", status);
        }
        (self.put)(r);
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
        if let Some(l) = live {
            r.set("qcur", l.pool.queued().to_string());
            r.set("qmax", l.pool.queued_most().to_string());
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
        r.set("bin", t.bytes_in.to_string());
        r.set("bout", t.bytes_out.to_string());
        r.set("econ", t.connect_errors.to_string());
        r.set("eresp", t.response_errors.to_string());
        r.set("cli_abrt", t.client_aborts.to_string());
        r.set("srv_abrt", t.server_aborts.to_string());
        r.set("wretr", t.retries.to_string());
        if self.mode == Mode::Http {
            r.set("req_tot", t.requests_total.to_string());
            r.set("rate", t.requests_rate.to_string());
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

/// The `status` of a server in `show stat`, as `stats_fill_sv_line` (stats-proxy.c) words it. MAINT
/// wins over the health check. DRAIN and NOLB (stopping) are shown only while the server is up: a
/// drained server that is down is DOWN there. `via`: the `proxy/server` that a maintenance is inherited from, if it is.
/// Not modelled here: `MAINT (resolution)` for a name that does not resolve.
fn server_status(admin: Option<AdminState>, up: bool, stopping: bool, via: Option<String>) -> String {
    match admin {
        Some(AdminState::Maint) => match via {
            Some(via) => format!("MAINT (via {via})"),
            None => "MAINT".to_owned(),
        },
        _ if up && stopping => "NOLB".to_owned(),
        Some(AdminState::Drain) if up => "DRAIN".to_owned(),
        _ if up => "UP".to_owned(),
        _ => "DOWN".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maint_and_drain_are_words_of_show_stat() {
        assert_eq!(server_status(Some(AdminState::Maint), true, false, None), "MAINT");
        assert_eq!(server_status(Some(AdminState::Maint), false, false, None), "MAINT");
        assert_eq!(server_status(Some(AdminState::Drain), true, false, None), "DRAIN");
        assert_eq!(server_status(Some(AdminState::Drain), false, false, None), "DOWN");
        assert_eq!(server_status(Some(AdminState::Ready), true, false, None), "UP");
        assert_eq!(server_status(Some(AdminState::Ready), false, false, None), "DOWN");
        assert_eq!(server_status(None, true, false, None), "UP");
        // One that is stopping, as HAProxy puts them: after MAINT, before DRAIN.
        assert_eq!(server_status(Some(AdminState::Ready), true, true, None), "NOLB");
        assert_eq!(server_status(Some(AdminState::Drain), true, true, None), "NOLB");
        assert_eq!(server_status(Some(AdminState::Maint), true, true, None), "MAINT");
        assert_eq!(server_status(Some(AdminState::Ready), false, true, None), "DOWN");
    }

    /// A maintenance inherited from the tracked server names it, as HAProxy does.
    #[test]
    fn an_inherited_maintenance_names_the_server_it_comes_from() {
        assert_eq!(server_status(Some(AdminState::Maint), true, false, Some("be/b".into())), "MAINT (via be/b)");
    }
}
