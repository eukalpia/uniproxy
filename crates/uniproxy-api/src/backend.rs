//! The seam between the sans-IO command core and live proxy state. The embedding runtime
//! implements [`Backend`]; the traits are object-safe so `execute` takes `&mut dyn Backend`.
//!
//! Methods with a default body are optional: the default is "not implemented" (for commands) or
//! "nothing to report" (for listings), so a backend only overrides what it supports.

use std::net::IpAddr;

use crate::certs::CertFiles;
use crate::ocsp::OcspFiles;
use crate::crt_lists::CrtListFiles;
use crate::trace::{TraceSettings, TraceSource};
use crate::trust::TrustFiles;
use crate::command::{AdminState, BackendCmd, CounterScope, HealthState, MapEntry, MapKind, RateLimit, ServerRef, Weight};
use crate::level::Level;
use crate::quic::QuicQuery;
use crate::sess::{SessQuery, SessionRows};
use crate::model::{Activity, ErrorReport, Info, MapSummary, Resolver, ServerConns, ServerState, StatRow, TableSummary};

/// A runtime object the executor can ask for `show` data and change.
pub trait Backend {
    /// Process information for `show info`.
    fn info(&self) -> Info;

    /// One row per frontend, backend, server (and listener) for `show stat`.
    fn stats(&self) -> Vec<StatRow>;

    /// Server state rows for `show servers state`.
    fn servers(&self) -> Vec<ServerState>;

    /// Connections in use per server, for `show servers conn`.
    fn server_conns(&self) -> ServerConns {
        ServerConns::default()
    }

    /// Names of all backends, in configuration order.
    fn backend_names(&self) -> Vec<String>;

    /// Whether a backend is called `name`. As in HAProxy, `#<id>` names a backend by its number.
    fn has_backend(&self, name: &str) -> bool {
        self.backend_names().iter().any(|n| n == name)
    }

    /// The name of the backend that `name` names (see [`Backend::has_backend`]).
    fn backend_name(&self, name: &str) -> Option<String> {
        self.backend_names().into_iter().find(|n| n == name)
    }

    /// Where the name of the backend ends in `<backend>/<server>`. The parser ends it at the last `/`, but a server
    /// that is called by its address may have more of them (`unix:/run/app.sock`, `app.internal:80/2`), and only
    /// the backend knows its servers.
    fn resolve(&self, target: &ServerRef) -> ServerRef {
        target.clone()
    }

    /// A server to control, or `None` when the backend or server does not exist.
    fn server(&mut self, backend: &str, server: &str) -> Option<&mut dyn ServerControl>;

    /// A frontend to control, or `None` when it does not exist.
    fn frontend(&mut self, name: &str) -> Option<&mut dyn FrontendControl>;

    /// `set maxconn global`.
    fn set_global_maxconn(&mut self, _value: u32) -> Result<(), String> {
        Err(not_implemented("set maxconn global"))
    }

    /// `set rate-limit <setting> global`.
    fn set_rate_limit(&mut self, _setting: RateLimit, _value: u32) -> Result<(), String> {
        Err(not_implemented("set rate-limit"))
    }

    /// `clear counters [all | server ...]`. The default has no counters to clear.
    fn clear_counters(&mut self, _scope: &CounterScope) -> Result<(), String> {
        Ok(())
    }

    /// `publish backend`, `unpublish backend`, `enable|disable dynamic-cookie backend` and
    /// `set dynamic-cookie-key backend`. An error is the text to answer with.
    fn control_backend(&mut self, cmd: &BackendCmd) -> Result<(), String> {
        Err(not_implemented(cmd.keyword()))
    }

    /// `shutdown session <id>`.
    fn shutdown_session(&mut self, _id: u64) -> Result<(), String> {
        Err(not_implemented("shutdown session"))
    }

    /// `dump stats-file`: the counters as the stats-file of HAProxy has them; `None` if this
    /// process keeps none.
    fn dump_stats_file(&self) -> Option<String> {
        None
    }

    /// The names and the addresses that the anonymized mode hides in what is printed.
    fn anon_names(&self) -> Vec<String> {
        Vec::new()
    }

    /// The global anonymizing key; zero when there is none.
    fn anon_global_key(&self) -> u32 {
        0
    }

    fn set_anon_global_key(&mut self, _key: u32) -> Result<(), String> {
        Err(not_implemented("set anon global-key"))
    }

    /// A process-wide variable: its type and its value as text, for `get var`.
    fn process_var(&self, _name: &str) -> Option<(&'static str, String)> {
        None
    }

    /// Sets a process-wide variable to `text`, for `set var`.
    fn set_process_var(&mut self, _name: &str, _text: &str) -> Result<(), String> {
        Err(not_implemented("set var"))
    }

    /// The open connections of `query`, at most `limit`, for `show sess`.
    fn sessions(&self, _query: &SessQuery, _limit: usize) -> Result<SessionRows, String> {
        Err(not_implemented("show sess"))
    }

    /// The QUIC connections of `query`, at most `limit`, for `show quic`: rows that carry `quic`.
    fn quic_conns(&self, _query: &QuicQuery, _limit: usize) -> Result<SessionRows, String> {
        Err(not_implemented("show quic"))
    }

    /// The servers, for the commands that add and remove them; `None`: they stay as they are.
    fn roster(&mut self) -> Option<&mut dyn crate::roster::Roster> {
        None
    }

    /// The crt-list lines of the HTTPS listener. `None`: the configuration has none.
    fn crt_lists(&mut self) -> Option<&mut dyn CrtListFiles> {
        None
    }

    /// The certificate files for `show|new|set|commit|abort|del ssl cert`. `None`: the backend
    /// keeps none, and the commands say so.
    fn certs(&mut self) -> Option<&mut dyn CertFiles> {
        None
    }

    /// The OCSP responses for `show|set|update ssl ocsp-response` and `show ssl ocsp-updates`. `None`:
    /// the backend keeps none, and the commands say so.
    fn ocsp(&mut self) -> Option<&mut dyn OcspFiles> {
        None
    }

    /// The ACME certificates for `acme status`, `acme renew` and `acme challenge_ready`. `None`:
    /// the backend has none, and the commands say so.
    fn acme(&self) -> Option<&dyn crate::acme::AcmeControl> {
        None
    }

    /// The CA and CRL files for `show|new|set|add|commit|abort|del ssl ca-file|crl-file`. `None`:
    /// the backend keeps none, and the commands say so.
    fn trust_files(&mut self) -> Option<&mut dyn TrustFiles> {
        None
    }

    /// The answer to `show cache`.
    fn show_cache(&self) -> String {
        String::new()
    }

    /// `clear cache [<site>]`: empties the response caches, or that of the site, and says what was in
    /// them.
    fn clear_cache(&mut self, _site: Option<&str>) -> Result<String, String> {
        Err("No such cache.".to_owned())
    }

    /// Stick tables for `show table`, `set table`, `clear table`.
    fn tables(&self) -> Vec<TableSummary> {
        Vec::new()
    }

    /// The `peers` sections for `show peers` and the metrics.
    fn peers(&self) -> crate::peers::PeersState {
        crate::peers::PeersState::default()
    }

    /// The addresses that are shared with other machines, for `show vrrp` and the metrics.
    fn vrrp(&self) -> crate::vrrp::VrrpState {
        crate::vrrp::VrrpState::default()
    }

    /// A stick table by name.
    fn table(&mut self, _name: &str) -> Option<&mut dyn StickTable> {
        None
    }

    /// Loop lag and overload level for `show activity` and `show threads`. `None` when the
    /// backend cannot report them (the command then says it is not implemented).
    fn activity(&self) -> Option<Activity> {
        None
    }

    /// The source of `trace`, as it is set now. `None`: there is none.
    fn trace(&self) -> Option<TraceSource> {
        None
    }

    fn set_trace(&mut self, _settings: TraceSettings) {}

    /// Whether a `wait` condition holds: `Ok(true)` when it does, `Ok(false)` while it does not,
    /// `Err` with the reason when it never will. Checked again while the driver waits.
    fn wait_check(&self, _condition: &crate::command::WaitCondition) -> Result<bool, String> {
        Err("'wait' conditions are not supported here.".into())
    }

    /// How the `wait` that runs now has ended: whoever drives the commands waits before it has this one
    /// executed.
    fn waited(&mut self) -> Result<String, String> {
        Err("'wait' is run by the runtime API's driver, which waits between checks.".into())
    }

    /// The rings of the log, for `show events` without a name.
    fn event_rings(&self) -> Vec<EventRing> {
        Vec::new()
    }

    /// The lines a ring holds, oldest first, without their ends. `None`: there is no such ring.
    fn event_lines(&self, _ring: &str) -> Option<Vec<Vec<u8>>> {
        None
    }

    /// The last bad request and response of each proxy, for `show errors`.
    fn errors(&self) -> Vec<ErrorReport> {
        Vec::new()
    }

    /// The messages told during the startup, for `show startup-logs`.
    fn startup_logs(&self) -> String {
        String::new()
    }

    /// The filters at work in the proxy of that name; `None`: there is none.
    fn filters(&self, _proxy: &str) -> Option<Vec<crate::filters::Filter>> {
        None
    }

    /// The packages the program is built from (name, version), for `show libs`.
    fn libs(&self) -> Vec<(String, String)> {
        Vec::new()
    }

    /// The sockets the runtime API is reached on, for `show cli sockets`.
    fn cli_sockets(&self) -> Vec<CliSocket> {
        Vec::new()
    }

    /// The environment variables of the process, for `show env`.
    fn env(&self) -> Vec<(String, String)> {
        Vec::new()
    }

    /// The DNS servers that are asked for the addresses of servers, for `show resolvers`.
    fn resolvers(&self) -> Vec<Resolver> {
        Vec::new()
    }

    /// Maps or ACLs for `show map` / `show acl` with no name.
    fn maps(&self, _kind: MapKind) -> Vec<MapSummary> {
        Vec::new()
    }

    /// A map or ACL by name, or by number (`#<id>`).
    fn map(&self, _kind: MapKind, _name: &str) -> Option<Box<dyn MapTable>> {
        None
    }
}

/// A socket of the runtime API: its address, and the level that a session on it starts with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliSocket {
    pub address: String,
    pub level: Level,
}

/// Control of one server. Each method returns `Err` with a HAProxy-style message when the
/// backend refuses (for example a weight the load balancer cannot take).
pub trait ServerControl {
    fn set_admin_state(&mut self, state: AdminState) -> Result<(), String>;
    fn set_weight(&mut self, weight: Weight) -> Result<(), String>;
    /// `(user weight, initial weight)`, for `get weight`.
    fn weights(&self) -> (u32, u32);
    /// Changes the address and, when given, the port. Returns HAProxy's report of the change.
    fn set_addr(&mut self, addr: &str, port: Option<u16>) -> Result<String, String>;
    fn set_health(&mut self, state: HealthState) -> Result<(), String>;
    fn set_agent(&mut self, up: bool) -> Result<(), String>;
    /// Where the health checks go from now on; `None`: that stays.
    fn set_check_place(&mut self, addr: Option<IpAddr>, port: Option<u16>) -> Result<(), String>;
    fn set_agent_place(&mut self, addr: Option<IpAddr>, port: Option<u16>) -> Result<(), String>;
    /// What the agent is sent.
    fn set_agent_send(&mut self, text: &str) -> Result<(), String>;
    fn set_health_check(&mut self, enabled: bool) -> Result<(), String>;
    fn set_agent_check(&mut self, enabled: bool) -> Result<(), String>;
    fn set_maxconn(&mut self, value: u32) -> Result<(), String>;
    fn shutdown_sessions(&mut self) -> Result<(), String>;
}

/// Control of one frontend.
pub trait FrontendControl {
    fn set_enabled(&mut self, enabled: bool) -> Result<(), String>;
    fn set_maxconn(&mut self, value: u32) -> Result<(), String>;
    fn shutdown(&mut self) -> Result<(), String>;
}

/// One stick-table entry, as `show table` prints it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableEntry {
    /// Printed in front of the entry (HAProxy prints the entry's address there). The backend
    /// gives a stable identifier derived from the key, since addresses are not exposed.
    pub ptr: String,
    /// The key, as printed after `key=`.
    pub key: String,
    /// Connections tracked on the entry (`use=`).
    pub use_count: u32,
    /// Milliseconds until the entry expires (`exp=`), 0 when it has.
    pub expire_ms: u64,
    /// Stored data in HAProxy's data-type order.
    pub data: Vec<TableValue>,
}

/// One stored value of a stick-table entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableValue {
    /// The data type without its index or period: `conn_rate`, `gpc`, `gpc0`.
    pub name: String,
    /// Element index for an array type, 0 otherwise.
    pub index: u32,
    /// How the value is printed: `conn_rate(10000)` for a rate with its period, `gpc1` for a
    /// counter.
    pub label: String,
    /// The value, as the `data.<type>` filters compare it.
    pub value: i128,
}

/// A stick table.
pub trait StickTable {
    fn summary(&self) -> TableSummary;
    fn entries(&self) -> Vec<TableEntry>;
    /// Looks up one entry by the key as typed on the command line.
    fn entry(&self, key: &str) -> Option<TableEntry> {
        self.entries().into_iter().find(|e| e.key == key)
    }
    /// The entry that `show table` prints with this number.
    fn entry_at(&self, ptr: u64) -> Option<TableEntry> {
        let (ptr, mut found) = (format!("0x{ptr:016x}"), None);
        self.for_each_entry(&mut |e| {
            if e.ptr == ptr {
                found = Some(e);
            }
            found.is_none()
        });
        found
    }
    /// Streams entries to `f` until exhausted or `f` returns `false`, so bounded commands do not
    /// have to allocate the whole table at once.
    fn for_each_entry(&self, f: &mut dyn FnMut(TableEntry) -> bool) {
        for e in self.entries() {
            if !f(e) {
                break;
            }
        }
    }
    /// Creates or updates the entry for `key` with the given `<type> <value>` pairs (the
    /// `data.` prefix already removed).
    fn set(&mut self, key: &str, data: &[(String, String)]) -> Result<(), String>;
    /// The same for an entry whose key is as `entries` prints it.
    fn set_printed(&mut self, key: &str, data: &[(String, String)]) -> Result<(), String> {
        self.set(key, data)
    }
    /// Removes the entry for `key`, as `entries` prints it. Returns false when there was none.
    fn remove(&mut self, key: &str) -> bool;
    /// Removes the entries that `is_doomed` names. A table that is large does it while it looks at them,
    /// and does not copy them first.
    fn remove_those(&mut self, is_doomed: &mut dyn FnMut(&TableEntry) -> bool) {
        let doomed: Vec<TableEntry> = self.entries().into_iter().filter(|e| is_doomed(e)).collect();
        for e in doomed {
            self.remove(&e.key);
        }
    }
    /// Removes every entry. Returns how many there were.
    fn clear(&mut self) -> usize;
}

/// A ring of the log, as `show events` lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventRing {
    pub name: String,
    pub description: String,
    /// Lines the ring refused: too big, or the writers could not wait for them.
    pub dropped: u64,
}

/// An entry of a map or of the list of an ACL, which has no value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapRow {
    pub id: u64,
    pub key: Vec<u8>,
    pub value: Vec<u8>,
}

/// What one way of matching finds for a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapMatch {
    /// As after `-m`: `str`, `ip` and so on.
    pub method: &'static str,
    pub icase: bool,
    /// The entry is found without looking at the others.
    pub indexed: bool,
    pub entry: Option<MapRow>,
}

/// A map, or the list of an ACL. `version`: one that `prepare` has created, or the one in use.
pub trait MapTable {
    /// Up to `max` entries, beginning at 0 or where the call before says; `None`: there is no
    /// such version.
    fn page(&self, version: Option<u32>, from: usize, max: usize) -> Option<(Vec<MapRow>, Option<usize>)>;
    fn lookup(&self, value: &str) -> Vec<MapMatch>;
    fn add(&self, version: Option<u32>, entries: &[(String, String)]) -> Result<(), String>;
    /// Returns false when there is no such entry, as does `set`.
    fn del(&self, entry: &MapEntry) -> bool;
    fn set(&self, entry: &MapEntry, value: &str) -> bool;
    fn clear(&self, version: Option<u32>) -> Result<(), String>;
    /// Begins a new version, and returns its number.
    fn prepare(&self) -> Result<u32, String>;
    fn commit(&self, version: u32) -> Result<(), String>;
}

/// The reply for a command the backend does not implement.
pub(crate) fn not_implemented(what: &str) -> String {
    format!("'{what}' is not implemented.\n")
}
