//! The runtime API (HAProxy stats-socket commands, `uniproxy-api`) over the live proxy:
//! statistics, server states, and server controls. Names are those of the statistics:
//! backend `<host>#<n>` (n-th route of the site), server `<addr>#<k>` (or just `<addr>`).

use std::sync::Arc;

use uniproxy_api::{
    AdminState as ApiAdmin, Backend, FrontendControl, HealthState, Info, ProxyKind, ServerControl, ServerState,
    StatRow, Weight,
};
use uniproxy_core::lb::{AdminState, Server};

use crate::service::{HttpService, RouteRt};

/// One command session's view of the proxy. Built per request; cheap.
pub struct Api<'a> {
    svc: &'a HttpService,
    started: std::time::Instant,
    current: Option<ServerCtl>,
}

impl<'a> Api<'a> {
    pub fn new(svc: &'a HttpService) -> Self {
        Api { svc, started: svc.started, current: None }
    }

    /// Runs one line of commands at `level` and returns the reply text.
    pub fn run(&mut self, line: &str, level: uniproxy_api::Level) -> String {
        let mut session = uniproxy_api::Session::new(level);
        let cmds = match uniproxy_api::parse_line(line) {
            Ok(c) => c,
            Err(e) => return format!("{e}\n"),
        };
        let mut out = String::new();
        for cmd in &cmds {
            out.push_str(&uniproxy_api::execute(cmd, &mut session, self).text);
        }
        out
    }

    /// (backend name, route index) for proxy routes.
    fn backends(&self) -> impl Iterator<Item = (&'a str, usize)> + 'a {
        let svc = self.svc;
        svc.backend_names.iter().enumerate().filter_map(move |(i, n)| match &svc.routes[i] {
            RouteRt::Proxy { .. } => Some((n.as_str(), i)),
            RouteRt::Redirect { .. } => None,
        })
    }

    fn pool(&self, route: usize) -> Option<&'a uniproxy_core::lb::Pool> {
        match &self.svc.routes[route] {
            RouteRt::Proxy { pool, .. } => Some(pool),
            RouteRt::Redirect { .. } => None,
        }
    }
}

fn server_name(srv: &Server, k: usize) -> String {
    format!("{}#{k}", srv.addr)
}

/// Controls of one server.
struct ServerCtl(Arc<Server>);

impl ServerControl for ServerCtl {
    fn set_admin_state(&mut self, st: ApiAdmin) -> Result<(), String> {
        self.0.set_admin_state(match st {
            ApiAdmin::Ready => AdminState::Ready,
            ApiAdmin::Drain => AdminState::Drain,
            ApiAdmin::Maint => AdminState::Maint,
        });
        Ok(())
    }
    fn set_weight(&mut self, w: Weight) -> Result<(), String> {
        let v = match w {
            Weight::Absolute(v) => v,
            Weight::Percent(p) => u32::from(self.0.initial_weight) * p / 100,
        };
        if v > 256 {
            return Err("Weight value is too high.\n".into());
        }
        self.0.set_weight(v as u16);
        Ok(())
    }
    fn weights(&self) -> (u32, u32) {
        (u32::from(self.0.weight()), u32::from(self.0.initial_weight))
    }
    fn set_addr(&mut self, _addr: &str, _port: Option<u16>) -> Result<(), String> {
        Err("Changing a server address at runtime is not supported yet.\n".into())
    }
    fn set_health(&mut self, st: HealthState) -> Result<(), String> {
        self.0.set_up(matches!(st, HealthState::Up));
        Ok(())
    }
    fn set_agent(&mut self, _up: bool) -> Result<(), String> {
        Err("Agent checks are not supported yet.\n".into())
    }
    fn set_health_check(&mut self, enabled: bool) -> Result<(), String> {
        self.0.set_checks_enabled(enabled);
        Ok(())
    }
    fn set_agent_check(&mut self, _enabled: bool) -> Result<(), String> {
        Err("Agent checks are not supported yet.\n".into())
    }
    fn set_maxconn(&mut self, value: u32) -> Result<(), String> {
        self.0.set_max_connections(value);
        Ok(())
    }
    fn shutdown_sessions(&mut self) -> Result<(), String> {
        Err("Shutting down sessions is not supported yet.\n".into())
    }
}

impl Backend for Api<'_> {
    fn info(&self) -> Info {
        let mut i = Info::default();
        i.set("Name", "UniProxy");
        i.set("Version", env!("CARGO_PKG_VERSION"));
        i.set("Pid", std::process::id().to_string());
        i.set("Nbthread", self.svc.opts.threads.to_string());
        let up = self.started.elapsed().as_secs();
        i.set("Uptime_sec", up.to_string());
        i.set("Uptime", format!("{}d {}h{:02}m{:02}s", up / 86400, up / 3600 % 24, up / 60 % 60, up % 60));
        i.set("Maxconn", self.svc.opts.max_connections.to_string());
        i.set("CurrConns", crate::conn::live_connections().to_string());
        i.set("node", "uniproxy");
        i
    }

    fn stats(&self) -> Vec<StatRow> {
        self.svc.sync_health();
        let snap = self.svc.stats().snapshot(self.svc.stats().now_ms());
        let mut rows = Vec::new();
        for (iid, f) in snap.frontends.iter().enumerate() {
            let mut r = StatRow::new(ProxyKind::Frontend);
            r.set("pxname", f.name.clone());
            r.set("svname", "FRONTEND");
            r.set("scur", f.connections_current.to_string());
            r.set("stot", f.connections_total.to_string());
            r.set("slim", self.svc.opts.max_connections.to_string());
            r.set("bin", f.bytes_in.to_string());
            r.set("bout", f.bytes_out.to_string());
            r.set("dreq", f.denied.to_string());
            r.set("ereq", f.errors.to_string());
            r.set("status", "OPEN");
            r.set("pid", "1");
            r.set("iid", (iid + 1).to_string());
            r.set("sid", "0");
            r.set("type", "0");
            r.set("rate", f.connections_rate.to_string());
            r.set("req_rate", f.requests_rate.to_string());
            r.set("req_tot", f.requests_total.to_string());
            for (k, name) in ["hrsp_1xx", "hrsp_2xx", "hrsp_3xx", "hrsp_4xx", "hrsp_5xx", "hrsp_other"].iter().enumerate() {
                r.set(name, f.responses[k].to_string());
            }
            r.set("mode", "http");
            rows.push(r);
        }
        let base = snap.frontends.len();
        for (bi, b) in snap.backends.iter().enumerate() {
            let iid = (base + bi + 1).to_string();
            for (si, s) in snap.servers.iter().filter(|s| s.backend == b.name).enumerate() {
                let mut r = StatRow::new(ProxyKind::Server);
                traffic(&mut r, &s.traffic);
                r.set("pxname", b.name.clone());
                r.set("svname", s.name.clone());
                r.set("status", if s.up { "UP" } else { "DOWN" });
                r.set("weight", s.weight.to_string());
                r.set("act", if s.backup { "0" } else { "1" });
                r.set("bck", if s.backup { "1" } else { "0" });
                r.set("chkfail", s.check_failures.to_string());
                r.set("chkdown", s.down_transitions.to_string());
                r.set("lastchg", s.last_change_secs.to_string());
                r.set("pid", "1");
                r.set("iid", iid.clone());
                r.set("sid", (si + 1).to_string());
                r.set("type", "2");
                r.set("mode", "http");
                rows.push(r);
            }
            let mut r = StatRow::new(ProxyKind::Backend);
            traffic(&mut r, &b.traffic);
            r.set("pxname", b.name.clone());
            r.set("svname", "BACKEND");
            r.set("status", if b.is_up() { "UP" } else { "DOWN" });
            r.set("act", b.servers.to_string());
            r.set("pid", "1");
            r.set("iid", iid);
            r.set("sid", "0");
            r.set("type", "1");
            r.set("mode", "http");
            rows.push(r);
        }
        rows
    }

    fn servers(&self) -> Vec<ServerState> {
        let mut out = Vec::new();
        for (bi, (be, route)) in self.backends().enumerate() {
            let Some(pool) = self.pool(route) else { continue };
            for (k, srv) in pool.servers().iter().enumerate() {
                out.push(ServerState {
                    be_id: (bi + 1) as u32,
                    be_name: be.to_string(),
                    srv_id: (k + 1) as u32,
                    srv_name: server_name(srv, k),
                    srv_addr: srv.addr.ip().to_string(),
                    srv_op_state: if srv.is_up() { 2 } else { 0 },
                    srv_admin_state: match srv.admin_state() {
                        AdminState::Ready => 0,
                        AdminState::Drain => 8,
                        AdminState::Maint => 1,
                    },
                    srv_uweight: u32::from(srv.weight()),
                    srv_iweight: u32::from(srv.initial_weight),
                    srv_check_state: u32::from(srv.checks_enabled()) * 6,
                    srv_port: srv.addr.port(),
                    srv_use_ssl: u32::from(srv.tls.is_some()),
                    ..ServerState::default()
                });
            }
        }
        out
    }

    fn backend_names(&self) -> Vec<String> {
        self.backends().map(|(n, _)| n.to_string()).collect()
    }

    fn server(&mut self, backend: &str, server: &str) -> Option<&mut dyn ServerControl> {
        let (_, route) = self.backends().find(|(n, _)| *n == backend)?;
        let pool = self.pool(route)?;
        let found = pool
            .servers()
            .iter()
            .enumerate()
            .find(|(k, s)| server_name(s, *k) == server || s.addr.to_string() == server)
            .map(|(_, s)| s.clone())?;
        self.current = Some(ServerCtl(found));
        self.current.as_mut().map(|c| c as &mut dyn ServerControl)
    }

    fn frontend(&mut self, _name: &str) -> Option<&mut dyn FrontendControl> {
        None
    }
}

fn traffic(r: &mut StatRow, t: &uniproxy_stats::Traffic) {
    r.set("scur", t.sessions_current.to_string());
    r.set("stot", t.sessions_total.to_string());
    r.set("bin", t.bytes_in.to_string());
    r.set("bout", t.bytes_out.to_string());
    r.set("econ", t.connect_errors.to_string());
    r.set("eresp", t.response_errors.to_string());
    r.set("wretr", t.retries.to_string());
    r.set("req_tot", t.requests_total.to_string());
    r.set("rate", t.requests_rate.to_string());
    for (k, name) in ["hrsp_1xx", "hrsp_2xx", "hrsp_3xx", "hrsp_4xx", "hrsp_5xx", "hrsp_other"].iter().enumerate() {
        r.set(name, t.responses[k].to_string());
    }
    if let Some(d) = t.connect_time.mean() {
        r.set("ctime", d.as_millis().to_string());
    }
    if let Some(d) = t.response_time.mean() {
        r.set("rtime", d.as_millis().to_string());
    }
    if let Some(d) = t.total_time.mean() {
        r.set("ttime", d.as_millis().to_string());
    }
}
