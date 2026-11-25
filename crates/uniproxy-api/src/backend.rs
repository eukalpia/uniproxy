//! The seam between the sans-IO command core and live proxy state. The embedding runtime
//! implements [`Backend`]; the traits are object-safe so `execute` takes `&mut dyn Backend`.
//!
//! Methods with a default body are optional: the default is "not implemented" (for commands) or
//! "nothing to report" (for listings), so a backend only overrides what it supports.

use crate::command::{AdminState, CounterScope, HealthState, MapKind, RateLimit, Weight};
use crate::model::{Activity, Info, MapSummary, ServerState, StatRow, TableSummary};

/// A runtime object the executor can ask for `show` data and change.
pub trait Backend {
    /// Process information for `show info`.
    fn info(&self) -> Info;

    /// One row per frontend, backend, server (and listener) for `show stat`.
    fn stats(&self) -> Vec<StatRow>;

    /// Server state rows for `show servers state`.
    fn servers(&self) -> Vec<ServerState>;

    /// Names of all backends, in configuration order.
    fn backend_names(&self) -> Vec<String>;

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

    /// `shutdown session <id>`.
    fn shutdown_session(&mut self, _id: &str) -> Result<(), String> {
        Err(not_implemented("shutdown session"))
    }

    /// Stick tables for `show table`, `set table`, `clear table`.
    fn tables(&self) -> Vec<TableSummary> {
        Vec::new()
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

    /// Maps or ACLs for `show map` / `show acl` with no name.
    fn maps(&self, _kind: MapKind) -> Vec<MapSummary> {
        Vec::new()
    }

    /// A map or ACL by name.
    fn map(&mut self, _kind: MapKind, _name: &str) -> Option<&mut dyn MapTable> {
        None
    }
}

/// Control of one server. Each method returns `Err` with a HAProxy-style message when the
/// backend refuses (for example a weight the load balancer cannot take).
pub trait ServerControl {
    fn set_admin_state(&mut self, state: AdminState) -> Result<(), String>;
    fn set_weight(&mut self, weight: Weight) -> Result<(), String>;
    /// `(user weight, initial weight)`, for `get weight`.
    fn weights(&self) -> (u32, u32);
    fn set_addr(&mut self, addr: &str, port: Option<u16>) -> Result<(), String>;
    fn set_health(&mut self, state: HealthState) -> Result<(), String>;
    fn set_agent(&mut self, up: bool) -> Result<(), String>;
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
    /// Creates or updates the entry for `key` with the given `<type> <value>` pairs (the
    /// `data.` prefix already removed).
    fn set(&mut self, key: &str, data: &[(String, String)]) -> Result<(), String>;
    /// Removes the entry for `key`. Returns false when there was none.
    fn remove(&mut self, key: &str) -> bool;
    /// Removes every entry. Returns how many there were.
    fn clear(&mut self) -> usize;
}

/// A map or ACL: key/value entries (ACLs have empty values).
pub trait MapTable {
    fn entries(&self) -> Vec<(String, String)>;
    fn add(&mut self, key: &str, value: &str) -> Result<(), String>;
    /// Returns false when the key was not present.
    fn del(&mut self, key: &str) -> bool;
    /// Replaces the value of an existing key. Returns false when the key is absent.
    fn set(&mut self, key: &str, value: &str) -> Result<bool, String>;
    fn clear(&mut self);
    fn lookup(&self, key: &str) -> Option<String>;
}

/// The reply for a command the backend does not implement.
pub(crate) fn not_implemented(what: &str) -> String {
    format!("'{what}' is not implemented.\n")
}
