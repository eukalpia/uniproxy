//! The runtime API (HAProxy stats-socket commands, `uniproxy-api`) over the live proxy:
//! statistics, server states, server controls, and stick tables. Names are those of the
//! statistics: backend `<host>#<n>` (n-th route of the site), server `<addr>#<k>` (or just
//! `<addr>`).

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use uniproxy_api::{
    Activity, AdminState as ApiAdmin, Backend, FrontendControl, HealthState, Info, ProxyKind, ServerControl,
    ServerState, StatRow, TableEntry, TableSummary, TableValue, Weight,
};
use uniproxy_core::lb::{AdminState, Pool, Server};
use uniproxy_rt as rt;
use uniproxy_stick::{DataType, Filter, Key, KeyType, StickEntry, StickError, Value};

use crate::service::{HttpService, RouteRt};

/// One command session's view of the proxy. Built per request; cheap.
pub struct Api<'a> {
    svc: &'a HttpService,
    started: std::time::Instant,
    current: Option<ServerCtl>,
    current_table: Option<TableCtl>,
}

impl<'a> Api<'a> {
    pub fn new(svc: &'a HttpService) -> Self {
        Api { svc, started: svc.started, current: None, current_table: None }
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
            RouteRt::Proxy(_) => Some((n.as_str(), i)),
            RouteRt::Redirect { .. } => None,
        })
    }

    fn pool(&self, route: usize) -> Option<&'a Pool> {
        match &self.svc.routes[route] {
            RouteRt::Proxy(p) => Some(&p.pool),
            RouteRt::Redirect { .. } => None,
        }
    }

    /// The pool of a backend, and the kind of its health check (`None`: the site has none).
    fn proxy_named(&self, name: &str) -> Option<(&'a Pool, Option<CheckLayer>)> {
        let (_, route) = self.backends().find(|(n, _)| *n == name)?;
        match &self.svc.routes[route] {
            RouteRt::Proxy(p) => Some((&p.pool, p.health.as_ref().map(|h| CheckLayer::of(&h.probe)))),
            RouteRt::Redirect { .. } => None,
        }
    }
}

fn server_name(srv: &Server, k: usize) -> String {
    format!("{}#{k}", srv.name())
}

/// How far the health check of a site goes.
#[derive(Clone, Copy)]
enum CheckLayer {
    /// The connection is the check.
    Four,
    /// Something is asked and the answer judged: HTTP, `tcp-check` steps, MySQL and the like.
    Seven,
}

impl CheckLayer {
    fn of(probe: &uniproxy_core::health::Probe) -> CheckLayer {
        match probe {
            uniproxy_core::health::Probe::Connect => CheckLayer::Four,
            _ => CheckLayer::Seven,
        }
    }
}

/// HAProxy's check codes for the states a server can show here (`check.c`, `HCHK_STATUS_*`):
/// L4OK is 6, L7OK (a layer-7 check that passed) is 15.
const HCHK_L4OK: u32 = 6;
const HCHK_L7OKD: u32 = 15;
/// `CHK_RES_PASSED`.
const CHK_RES_PASSED: u32 = 3;

/// The check status of a server whose site runs health checks, whose checks are enabled, and
/// which is up: `L4OK` for a connection, `L7OK` for a check with an answer. The runtime keeps no record of the
/// last probe's result, so this reports the state the probes maintain, not one probe's outcome.
/// Down servers and sites without checks report no status.
fn check_of(kind: Option<CheckLayer>, srv: &Server) -> Option<(&'static str, u32)> {
    let kind = kind?;
    if !(srv.checks_enabled() && srv.is_up()) {
        return None;
    }
    Some(match kind {
        CheckLayer::Four => ("L4OK", HCHK_L4OK),
        CheckLayer::Seven => ("L7OK", HCHK_L7OKD),
    })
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
        // `uniproxy_core::lb::Server::addr` is a plain field read on the hot path and keys the
        // idle connections, so it cannot change at runtime without a core change.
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
        // There is no registry of live sessions per server to shut down.
        Err("Shutting down sessions is not supported yet.\n".into())
    }
}

/// One stick table of the config, with the clock its entries expire on.
struct TableCtl {
    table: Arc<uniproxy_stick::StickTable>,
    epoch: Instant,
}

impl TableCtl {
    fn new(table: &Arc<uniproxy_stick::StickTable>, epoch: Instant) -> Self {
        TableCtl { table: table.clone(), epoch }
    }

    /// Milliseconds on the clock the table's entries are tracked with (the request path's).
    fn now(&self) -> u64 {
        rt::now().saturating_duration_since(self.epoch).as_millis() as u64
    }

    /// `rate` and `gpc_rate` print their period (`http_req_rate(10000)`), as HAProxy does.
    fn period_of(&self, ty: DataType) -> Option<u32> {
        self.table.schema().data.iter().find(|(t, _)| *t == ty).and_then(|(_, arg)| *arg)
    }

    /// One stored value. Rates carry their period in the label (`http_req_rate(10000)`).
    fn value_of(&self, ty: DataType, idx: u32, value: Value, label: &str) -> TableValue {
        let label = match self.period_of(ty) {
            Some(p) if ty.is_rate() => format!("{label}({p})"),
            _ => label.to_string(),
        };
        TableValue { name: ty.name().to_string(), index: idx, label, value: value.as_i128() }
    }
}

fn key_type_name(kt: KeyType) -> &'static str {
    match kt {
        KeyType::Ip => "ip",
        KeyType::Ipv6 => "ipv6",
        KeyType::Integer => "integer",
        KeyType::String => "string",
        KeyType::Binary => "binary",
    }
}

/// A key as `show table` prints it: an address, a decimal integer, the text of a string (escaped
/// like HAProxy's `dump_text`), or the hex of a binary key.
fn key_text(kt: KeyType, bytes: &[u8]) -> String {
    match kt {
        KeyType::Ip => bytes
            .get(..4)
            .and_then(|b| <[u8; 4]>::try_from(b).ok())
            .map(|b| Ipv4Addr::from(b).to_string())
            .unwrap_or_default(),
        KeyType::Ipv6 => bytes
            .get(..16)
            .and_then(|b| <[u8; 16]>::try_from(b).ok())
            .map(|b| Ipv6Addr::from(b).to_string())
            .unwrap_or_default(),
        KeyType::Integer => bytes
            .get(..4)
            .and_then(|b| <[u8; 4]>::try_from(b).ok())
            .map(|b| i32::from_be_bytes(b).to_string())
            .unwrap_or_default(),
        KeyType::String => {
            let mut out = String::new();
            for &c in bytes.iter().take_while(|&&c| c != 0) {
                match c {
                    b'\\' => out.push_str("\\\\"),
                    b' ' => out.push_str("\\ "),
                    b'=' => out.push_str("\\="),
                    c if c.is_ascii_graphic() => out.push(c as char),
                    c => out.push_str(&format!("\\x{c:02x}")),
                }
            }
            out
        }
        KeyType::Binary => bytes.iter().map(|b| format!("{b:02x}")).collect(),
    }
}

/// A key typed on the command line, before it is normalised by the table.
enum OwnedKey {
    Ip(IpAddr),
    Int(i32),
    Bytes(Vec<u8>),
}

impl OwnedKey {
    fn parse(kt: KeyType, text: &str) -> Result<Self, String> {
        let bad = || "Invalid key".to_string();
        Ok(match kt {
            KeyType::Ip => match text.parse::<IpAddr>() {
                Ok(a @ IpAddr::V4(_)) => OwnedKey::Ip(a),
                _ => return Err(bad()),
            },
            KeyType::Ipv6 => OwnedKey::Ip(text.parse::<IpAddr>().map_err(|_| bad())?),
            KeyType::Integer => OwnedKey::Int(text.parse::<i32>().map_err(|_| bad())?),
            KeyType::String => OwnedKey::Bytes(text.as_bytes().to_vec()),
            KeyType::Binary => {
                if text.is_empty() || !text.len().is_multiple_of(2) {
                    return Err(bad());
                }
                let bytes: Option<Vec<u8>> = (0..text.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok())
                    .collect();
                OwnedKey::Bytes(bytes.ok_or_else(bad)?)
            }
        })
    }

    fn as_key(&self) -> Key<'_> {
        match self {
            OwnedKey::Ip(a) => Key::Ip(*a),
            OwnedKey::Int(i) => Key::Int(*i),
            OwnedKey::Bytes(b) => Key::Str(b),
        }
    }
}

/// `name` or `name[index]` (HAProxy's spelling of an array element).
fn split_index(text: &str) -> Option<(&str, u32)> {
    match text.split_once('[') {
        None => Some((text, 0)),
        Some((name, rest)) => Some((name, rest.strip_suffix(']')?.parse().ok()?)),
    }
}

/// Maps a table error to HAProxy's text for it.
fn stick_error(e: StickError) -> String {
    match e {
        StickError::Key(_) => "Invalid key".into(),
        StickError::Full => "Unable to allocate a new entry".into(),
        StickError::NoData(_) => "Data type not stored in this table".into(),
        StickError::NotSettable(_) => "Data type cannot be set".into(),
        StickError::BadValue(_) => "Require a valid integer value to store".into(),
        StickError::BadIndex(_) => "index out of range in this data array".into(),
    }
}

impl uniproxy_api::StickTable for TableCtl {
    fn summary(&self) -> TableSummary {
        let schema = self.table.schema();
        TableSummary {
            name: schema.name.clone(),
            key_type: key_type_name(schema.key_type).to_string(),
            size: schema.size,
            used: self.table.len(),
            data_types: schema.data.iter().map(|(t, _)| t.name().to_string()).collect(),
        }
    }

    fn entries(&self) -> Vec<TableEntry> {
        let now = self.now();
        let schema = self.table.schema();
        let kt = schema.key_type;
        self.table
            .entries_matching(&Filter::default(), now)
            .into_iter()
            .map(|e: StickEntry| {
                // HAProxy prints an entry's address first; that is not exposed here, so the
                // pointer is a stable identifier of the key instead.
                let mut h = DefaultHasher::new();
                e.key().hash(&mut h);
                let mut values: Vec<(DataType, u32, Value)> =
                    e.snapshot(now).into_iter().filter(|(t, _, _)| *t != DataType::ConnCur).collect();
                // HAProxy dumps data types in their id order, array elements in index order.
                values.sort_by_key(|(t, i, _)| (t.id(), *i));
                let data = values
                    .into_iter()
                    .map(|(t, idx, v)| {
                        let label = if t.is_array() {
                            // `gpc3_rate` for `gpc_rate` element 3: the index goes after the prefix.
                            let name = t.name();
                            match name.split_once('_') {
                                Some((base, sfx)) => format!("{base}{idx}_{sfx}"),
                                None => format!("{name}{idx}"),
                            }
                        } else {
                            t.name().to_string()
                        };
                        self.value_of(t, idx, v, &label)
                    })
                    .collect();
                TableEntry {
                    ptr: format!("0x{:016x}", h.finish()),
                    key: key_text(kt, e.key()),
                    use_count: e.conn_cur(),
                    expire_ms: e.expire_at().saturating_sub(now),
                    data,
                }
            })
            .collect()
    }

    fn set(&mut self, key: &str, data: &[(String, String)]) -> Result<(), String> {
        let schema = self.table.schema();
        let owned = OwnedKey::parse(schema.key_type, key)?;
        // Check every pair before writing any, so a bad pair leaves the entry as it was.
        let mut writes = Vec::with_capacity(data.len());
        for (dt, text) in data {
            let (name, idx) = split_index(dt).ok_or("Unknown data type")?;
            let ty = DataType::from_name(name).ok_or("Unknown data type")?;
            if ty.is_rate() || ty.is_local() {
                return Err("Data type cannot be set".into());
            }
            let stored = schema.data.iter().any(|(t, _)| *t == ty);
            if !stored || ty == DataType::ServerKey {
                return Err("Data type not stored in this table".into());
            }
            let value = Value::parse(ty, text).ok_or("Require a valid integer value to store")?;
            writes.push((ty, idx, value));
        }
        let now = self.now();
        let entry = self.table.lookup_or_insert(&owned.as_key(), now).map_err(|_| "Invalid key".to_string())?;
        for (ty, idx, value) in writes {
            entry.set(ty, idx, value, now).map_err(stick_error)?;
        }
        Ok(())
    }

    fn remove(&mut self, key: &str) -> bool {
        let Ok(owned) = OwnedKey::parse(self.table.schema().key_type, key) else {
            return false;
        };
        self.table.clear_key(&owned.as_key()).unwrap_or(false)
    }

    fn clear(&mut self) -> usize {
        self.table.clear()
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
        let start = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs().saturating_sub(up);
        i.set("Start_time_sec", start.to_string());
        i.set("Maxconn", self.svc.opts.max_connections.to_string());
        i.set("CurrConns", crate::serve::live_connections().to_string());
        // Totals and rates over the sites' frontends. Not set: Run_queue (no runnable-task count),
        // Idle_pct (the loop lag is not idle time), Memmax_MB and PoolAlloc_MB (no allocator).
        let snap = self.svc.stats().snapshot(self.svc.stats().now_ms());
        let cum_conns: u64 = snap.frontends.iter().map(|f| f.connections_total).sum();
        let conn_rate: u64 = snap.frontends.iter().map(|f| f.connections_rate).sum();
        let cum_req: u64 = snap.frontends.iter().map(|f| f.requests_total).sum();
        i.set("CumConns", cum_conns.to_string());
        i.set("ConnRate", conn_rate.to_string());
        i.set("CumReq", cum_req.to_string());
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
            let proxy = self.proxy_named(&b.name);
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
                if let Some((pool, kind)) = proxy {
                    let srv = pool.servers().iter().enumerate().find(|(k, x)| server_name(x, *k) == s.name);
                    if let Some((_, srv)) = srv
                        && let Some((status, _)) = check_of(kind, srv)
                    {
                        r.set("check_status", status);
                    }
                }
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
            if let Some((pool, _)) = proxy {
                r.set("qcur", pool.queued().to_string());
            }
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
        let snap = self.svc.stats().snapshot(self.svc.stats().now_ms());
        let mut out = Vec::new();
        for (bi, (be, route)) in self.backends().enumerate() {
            let Some(pool) = self.pool(route) else { continue };
            let kind = self.proxy_named(be).and_then(|(_, k)| k);
            for (k, srv) in pool.servers().iter().enumerate() {
                let name = server_name(srv, k);
                let check = check_of(kind, srv);
                let last_change = snap
                    .servers
                    .iter()
                    .find(|s| s.backend == be && s.name == name)
                    .map_or(0, |s| s.last_change_secs);
                out.push(ServerState {
                    be_id: (bi + 1) as u32,
                    be_name: be.to_string(),
                    srv_id: (k + 1) as u32,
                    srv_name: name,
                    srv_addr: if srv.is_placed() { srv.addr().ip().to_string() } else { "-".into() },
                    srv_op_state: if srv.is_up() { 2 } else { 0 },
                    srv_admin_state: match srv.admin_state() {
                        AdminState::Ready => 0,
                        AdminState::Drain => 8,
                        AdminState::Maint => 1,
                    },
                    srv_uweight: u32::from(srv.weight()),
                    srv_iweight: u32::from(srv.initial_weight),
                    srv_last_change_secs: last_change,
                    srv_check_status: check.map_or(0, |(_, code)| code),
                    srv_check_result: check.map_or(0, |_| CHK_RES_PASSED),
                    // CHK_ST_CONFIGURED (2) when the site has a check, CHK_ST_ENABLED (4) too when it
                    // is enabled; 0 when there is no check.
                    srv_check_state: match kind {
                        Some(_) => 2 + if srv.checks_enabled() { 4 } else { 0 },
                        None => 0,
                    },
                    srv_port: srv.addr().port(),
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
            .find(|(k, s)| server_name(s, *k) == server || s.name() == server || s.addr().to_string() == server)
            .map(|(_, s)| s.clone())?;
        self.current = Some(ServerCtl(found));
        self.current.as_mut().map(|c| c as &mut dyn ServerControl)
    }

    fn frontend(&mut self, _name: &str) -> Option<&mut dyn FrontendControl> {
        None
    }

    fn tables(&self) -> Vec<TableSummary> {
        let mut names: Vec<&String> = self.svc.stick_tables.keys().collect();
        names.sort();
        names
            .into_iter()
            .map(|n| uniproxy_api::StickTable::summary(&TableCtl::new(&self.svc.stick_tables[n], self.svc.epoch)))
            .collect()
    }

    fn table(&mut self, name: &str) -> Option<&mut dyn uniproxy_api::StickTable> {
        let table = self.svc.stick_tables.get(name)?;
        self.current_table = Some(TableCtl::new(table, self.svc.epoch));
        self.current_table.as_mut().map(|t| t as &mut dyn uniproxy_api::StickTable)
    }

    fn activity(&self) -> Option<Activity> {
        let overload = match uniproxy_rt::overload::level() {
            uniproxy_rt::overload::Level::Normal => "normal",
            uniproxy_rt::overload::Level::Pressure => "pressure",
            uniproxy_rt::overload::Level::Overload => "overload",
        };
        Some(Activity {
            threads: self.svc.opts.threads,
            loop_lag_max_ms: uniproxy_rt::overload::max_lag().as_millis() as u64,
            overload,
        })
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
