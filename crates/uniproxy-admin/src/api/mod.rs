//! The runtime API (HAProxy stats-socket commands, `uniproxy-api`) over the live proxy:
//! statistics, server states, server controls, stick tables and lists. Names are those of the
//! statistics: backend `<host>#<n>` (n-th route of the site) or `tcp:<address>`, server
//! `<addr>#<k>` (or just `<addr>`).

mod certs;
mod lists;
mod servers;
mod stat;
mod tables;

use std::time::{SystemTime, UNIX_EPOCH};

use uniproxy_api::{Activity, Backend, FrontendControl, Info, Level, ServerControl, ServerState, Session, StatRow, TableSummary};
use uniproxy_core::overview::{self, server_name};
use uniproxy_rt::overload;

use crate::Admin;
use servers::ServerCtl;
use tables::TableCtl;

/// One request's view of the proxy. Cheap to make.
pub(crate) struct Api<'a> {
    admin: &'a Admin,
    server: Option<ServerCtl>,
    table: Option<TableCtl>,
}

impl<'a> Api<'a> {
    pub(crate) fn new(admin: &'a Admin) -> Self {
        Api { admin, server: None, table: None }
    }

    /// Runs the commands of a request body at `level` and returns the reply text. A payload
    /// (`<<`) runs over the following lines of the body.
    pub(crate) fn run(&mut self, body: &str, level: Level) -> String {
        let commands = match uniproxy_api::parse_text(body) {
            Ok(c) => c,
            Err(e) => return format!("{e}\n"),
        };
        let mut session = Session::new(level);
        commands.iter().map(|c| uniproxy_api::execute(c, &mut session, self).text).collect()
    }

    fn backends(&self) -> impl Iterator<Item = &'a overview::Backend> + use<'a> {
        self.admin.proxies.iter().flat_map(|p| &p.backends)
    }
}

impl Backend for Api<'_> {
    fn info(&self) -> Info {
        let mut i = Info::default();
        i.set("Name", "UniProxy");
        i.set("Version", env!("CARGO_PKG_VERSION"));
        i.set("Pid", std::process::id().to_string());
        i.set("Nbthread", self.admin.threads.to_string());
        let up = self.admin.started.elapsed().as_secs();
        i.set("Uptime_sec", up.to_string());
        i.set("Uptime", format!("{}d {}h{:02}m{:02}s", up / 86400, up / 3600 % 24, up / 60 % 60, up % 60));
        let start = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs().saturating_sub(up);
        i.set("Start_time_sec", start.to_string());
        i.set("Maxconn", self.admin.max_connections.to_string());
        // Not set: Run_queue (no runnable-task count), Idle_pct (the loop lag is not idle time),
        // Memmax_MB and PoolAlloc_MB (no allocator).
        let all = self.admin.snapshot().frontends;
        i.set("CurrConns", all.iter().map(|f| f.connections_current).sum::<i64>().max(0).to_string());
        i.set("CumConns", all.iter().map(|f| f.connections_total).sum::<u64>().to_string());
        i.set("ConnRate", all.iter().map(|f| f.connections_rate).sum::<u64>().to_string());
        i.set("CumReq", all.iter().map(|f| f.requests_total).sum::<u64>().to_string());
        i.set("node", "uniproxy");
        i
    }

    fn stats(&self) -> Vec<StatRow> {
        stat::rows(&self.admin.proxies)
    }

    fn servers(&self) -> Vec<ServerState> {
        servers::states(&self.admin.proxies)
    }

    fn backend_names(&self) -> Vec<String> {
        self.backends().map(|b| b.name.clone()).collect()
    }

    fn server(&mut self, backend: &str, server: &str) -> Option<&mut dyn ServerControl> {
        let pool = &self.backends().find(|b| b.name == backend)?.pool;
        let mut all = pool.servers().iter().enumerate();
        let (_, found) =
            all.find(|(k, s)| server_name(s, *k) == server || s.name() == server || s.addr().to_string() == server)?;
        Some(self.server.insert(ServerCtl(found.clone())))
    }

    fn frontend(&mut self, _name: &str) -> Option<&mut dyn FrontendControl> {
        None
    }

    fn certs(&mut self) -> Option<&mut dyn uniproxy_api::CertFiles> {
        Some(self)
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
