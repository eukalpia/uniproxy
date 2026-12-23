//! Data the backend hands to the renderer: `show info` fields, `show stat` rows, and the
//! `show servers state` rows. Field names are HAProxy's.

use std::collections::BTreeMap;

use crate::command::ErrorSide;

/// `show info` field names in HAProxy's order (`stat_cols_info` in `stats.c`). Output lists the
/// fields a backend sets, in this order; a field name's position here is its typed-output index.
pub const INFO_FIELDS: &[&str] = &[
    "Name",
    "Version",
    "Release_date",
    "Nbthread",
    "Nbproc",
    "Process_num",
    "Pid",
    "Uptime",
    "Uptime_sec",
    "Start_time_sec",
    "Memmax_MB",
    "Memmax_bytes",
    "PoolAlloc_MB",
    "PoolAlloc_bytes",
    "PoolUsed_MB",
    "PoolUsed_bytes",
    "PoolFailed",
    "Ulimit-n",
    "Maxsock",
    "Maxconn",
    "Hard_maxconn",
    "CurrConns",
    "CumConns",
    "CumReq",
    "MaxSslConns",
    "CurrSslConns",
    "CumSslConns",
    "Maxpipes",
    "PipesUsed",
    "PipesFree",
    "ConnRate",
    "ConnRateLimit",
    "MaxConnRate",
    "SessRate",
    "SessRateLimit",
    "MaxSessRate",
    "SslRate",
    "SslRateLimit",
    "MaxSslRate",
    "SslFrontendKeyRate",
    "SslFrontendMaxKeyRate",
    "SslFrontendSessionReuse_pct",
    "SslBackendKeyRate",
    "SslBackendMaxKeyRate",
    "SslCacheLookups",
    "SslCacheMisses",
    "CompressBpsIn",
    "CompressBpsOut",
    "CompressBpsRateLim",
    "ZlibMemUsage",
    "MaxZlibMemUsage",
    "Tasks",
    "Run_queue",
    "Idle_pct",
    "node",
    "description",
    "Stopping",
    "Jobs",
    "Unstoppable Jobs",
    "Listeners",
    "ActivePeers",
    "ConnectedPeers",
    "DroppedLogs",
    "BusyPolling",
    "FailedResolutions",
    "TotalBytesOut",
    "TotalSplicedBytesOut",
    "BytesOutRate",
    "DebugCommandsIssued",
    "CumRecvLogs",
    "Build info",
    "Tainted",
    "TotalWarnings",
    "MaxconnReached",
    "BootTime_ms",
    "Niced_tasks",
    "CurrStreams",
    "CumStreams",
    "BlockedTrafficWarnings",
    "PatternsAdded",
    "PatternsFreed",
    "NbThreadGroups",
    "Master_id",
    "Worker_id",
    "FipsMode",
    // Ours, after all of HAProxy's: its fields keep their numbers.
    "CumIdleConnsEvicted",
];

/// `show stat` CSV columns, management.txt 9.1 static fields 0..=118, in order.
pub const STAT_FIELDS: &[&str] = &[
    "pxname",
    "svname",
    "qcur",
    "qmax",
    "scur",
    "smax",
    "slim",
    "stot",
    "bin",
    "bout",
    "dreq",
    "dresp",
    "ereq",
    "econ",
    "eresp",
    "wretr",
    "wredis",
    "status",
    "weight",
    "act",
    "bck",
    "chkfail",
    "chkdown",
    "lastchg",
    "downtime",
    "qlimit",
    "pid",
    "iid",
    "sid",
    "throttle",
    "lbtot",
    "tracked",
    "type",
    "rate",
    "rate_lim",
    "rate_max",
    "check_status",
    "check_code",
    "check_duration",
    "hrsp_1xx",
    "hrsp_2xx",
    "hrsp_3xx",
    "hrsp_4xx",
    "hrsp_5xx",
    "hrsp_other",
    "hanafail",
    "req_rate",
    "req_rate_max",
    "req_tot",
    "cli_abrt",
    "srv_abrt",
    "comp_in",
    "comp_out",
    "comp_byp",
    "comp_rsp",
    "lastsess",
    "last_chk",
    "last_agt",
    "qtime",
    "ctime",
    "rtime",
    "ttime",
    "agent_status",
    "agent_code",
    "agent_duration",
    "check_desc",
    "agent_desc",
    "check_rise",
    "check_fall",
    "check_health",
    "agent_rise",
    "agent_fall",
    "agent_health",
    "addr",
    "cookie",
    "mode",
    "algo",
    "conn_rate",
    "conn_rate_max",
    "conn_tot",
    "intercepted",
    "dcon",
    "dses",
    "wrew",
    "connect",
    "reuse",
    "cache_lookups",
    "cache_hits",
    "srv_icur",
    "src_ilim",
    "qtime_max",
    "ctime_max",
    "rtime_max",
    "ttime_max",
    "eint",
    "idle_conn_cur",
    "safe_conn_cur",
    "used_conn_cur",
    "need_conn_est",
    "uweight",
    "agg_server_status",
    "agg_server_status_check",
    "agg_check_status",
    "srid",
    "sess_other",
    "h1_sess",
    "h2_sess",
    "h3_sess",
    "req_other",
    "h1req",
    "h2req",
    "h3req",
    "proto",
    "priv_idle_cur",
    "reqbin",
    "reqbout",
    "resbin",
    "resbout",
    "cache_hint_hits",
];

/// What a `show info` dump is made of: the fields a backend knows, by HAProxy name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Info {
    values: BTreeMap<&'static str, String>,
}

impl Info {
    /// Sets (or replaces) one field. Names outside [`INFO_FIELDS`] are kept but never printed.
    pub fn set(&mut self, name: &'static str, value: impl Into<String>) {
        self.values.insert(name, value.into());
    }

    /// The value of a field, if set.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.values.get(name).map(String::as_str)
    }

    /// Set fields in HAProxy's display order, with their positions in [`INFO_FIELDS`].
    pub fn ordered(&self) -> impl Iterator<Item = (usize, &'static str, &str)> + '_ {
        INFO_FIELDS
            .iter()
            .enumerate()
            .filter_map(move |(pos, name)| self.values.get(name).map(|v| (pos, *name, v.as_str())))
    }
}

/// Kind of a proxy object in `show stat`. The numeric value is the `type` column.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyKind {
    Frontend,
    Backend,
    Server,
    Listener,
}

impl ProxyKind {
    /// The `type` column (0 frontend, 1 backend, 2 server, 3 listener).
    pub fn type_code(self) -> u32 {
        match self {
            ProxyKind::Frontend => 0,
            ProxyKind::Backend => 1,
            ProxyKind::Server => 2,
            ProxyKind::Listener => 3,
        }
    }

    /// The `type` selector bit used by `show stat <iid> <type> <sid>` (1 FE, 2 BE, 4 SV). Listeners
    /// have no documented bit; they use 8.
    pub fn selector_bit(self) -> i32 {
        match self {
            ProxyKind::Frontend => 1,
            ProxyKind::Backend => 2,
            ProxyKind::Server => 4,
            ProxyKind::Listener => 8,
        }
    }

    /// The HAProxy letter used in typed `show stat` lines.
    pub fn letter(self) -> char {
        match self {
            ProxyKind::Frontend => 'F',
            ProxyKind::Backend => 'B',
            ProxyKind::Server => 'S',
            ProxyKind::Listener => 'L',
        }
    }

    /// The object name used in JSON output (`objType`).
    pub fn json_name(self) -> &'static str {
        match self {
            ProxyKind::Frontend => "Frontend",
            ProxyKind::Backend => "Backend",
            ProxyKind::Server => "Server",
            ProxyKind::Listener => "Listener",
        }
    }
}

/// One `show stat` row. Unset columns print as empty cells.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatRow {
    pub kind: ProxyKind,
    values: BTreeMap<&'static str, String>,
}

impl StatRow {
    pub fn new(kind: ProxyKind) -> Self {
        StatRow {
            kind,
            values: BTreeMap::new(),
        }
    }

    /// Sets a column by its 9.1 name.
    pub fn set(&mut self, name: &'static str, value: impl Into<String>) {
        self.values.insert(name, value.into());
    }

    /// The value of a column, if set.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.values.get(name).map(String::as_str)
    }

    /// Value of a column, or the empty string.
    pub fn cell(&self, name: &str) -> &str {
        self.get(name).unwrap_or("")
    }

    /// `iid` as a number (0 when unset).
    pub fn iid(&self) -> i64 {
        self.get("iid").and_then(|s| s.parse().ok()).unwrap_or(0)
    }

    /// `sid` as a number (0 when unset).
    pub fn sid(&self) -> i64 {
        self.get("sid").and_then(|s| s.parse().ok()).unwrap_or(0)
    }
}

/// One line of `show servers conn`: a server and its connections in use.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServerConn {
    pub be_id: u32,
    pub be_name: String,
    pub srv_id: u32,
    pub srv_name: String,
    pub addr: String,
    pub port: u16,
    /// Connections in use (leases held on the server).
    pub used: u32,
}

/// The rows of `show servers conn`, and the number of threads, which sets its last columns.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServerConns {
    pub threads: usize,
    pub rows: Vec<ServerConn>,
}

/// One line of `show servers state` (format version 1). Field order follows management.txt.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServerState {
    pub be_id: u32,
    pub be_name: String,
    pub srv_id: u32,
    pub srv_name: String,
    pub srv_addr: String,
    /// 0 stopped, 1 starting, 2 running, 3 stopping.
    pub srv_op_state: u32,
    /// Bit mask: 0x01 forced maint, 0x04 config maint, 0x08 forced drain, ...
    pub srv_admin_state: u32,
    pub srv_uweight: u32,
    pub srv_iweight: u32,
    pub srv_last_change_secs: u64,
    pub srv_check_status: u32,
    pub srv_check_result: u32,
    pub srv_check_health: u32,
    pub srv_check_state: u32,
    pub srv_agent_state: u32,
    pub bk_f_forced_id: u32,
    pub srv_f_forced_id: u32,
    /// Empty prints as `-`.
    pub srv_fqdn: String,
    pub srv_port: u16,
    /// Empty prints as `-`.
    pub srv_record: String,
    pub srv_use_ssl: u32,
    pub srv_check_port: u16,
    /// Empty prints as `-`.
    pub srv_check_addr: String,
    /// Empty prints as `-`.
    pub srv_agent_addr: String,
    pub srv_agent_port: u16,
}

/// Summary of a stick table for `show table` with no name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableSummary {
    pub name: String,
    pub key_type: String,
    pub size: usize,
    pub used: usize,
    pub data_types: Vec<String>,
}

/// Summary of a map or ACL for `show map` / `show acl` with no name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapSummary {
    /// Its number, for `#<id>`.
    pub id: usize,
    pub name: String,
    pub entries: usize,
    /// The version in use, and the last one that was prepared.
    pub version: u32,
    pub last_version: u32,
}

/// Stick-table data type names of HAProxy 2.x (`stktable_data_types`), in its order. A filter
/// or a `set table` must name one of these; the table decides whether it stores it.
pub const DATA_TYPES: &[&str] = &[
    "server_id",
    "gpt0",
    "gpc0",
    "gpc0_rate",
    "conn_cnt",
    "conn_rate",
    "conn_cur",
    "sess_cnt",
    "sess_rate",
    "http_req_cnt",
    "http_req_rate",
    "http_err_cnt",
    "http_err_rate",
    "bytes_in_cnt",
    "bytes_in_rate",
    "bytes_out_cnt",
    "bytes_out_rate",
    "gpc1",
    "gpc1_rate",
    "server_key",
    "http_fail_cnt",
    "http_fail_rate",
    "gpt",
    "gpc",
    "gpc_rate",
    "glitch_cnt",
    "glitch_rate",
];

/// A group of DNS servers, for `show resolvers`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolver {
    pub id: String,
    /// The servers, and the counters of each in the order in which they are printed.
    pub servers: Vec<(String, Vec<(&'static str, u64)>)>,
}

/// One bad message, as `show errors` shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorReport {
    /// As in a log line: `04/Mar/2009:15:46:56.081`.
    pub when: String,
    pub proxy: String,
    pub side: ErrorSide,
    pub reason: String,
    pub client: String,
    pub server: Option<String>,
    /// Length of the whole message; `data` may hold less.
    pub length: usize,
    pub position: usize,
    pub data: Vec<u8>,
}

/// What `show activity` and `show threads` report: the worst event-loop lag over the threads
/// and the overload level derived from it. HAProxy's per-thread counters have no equivalent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Activity {
    pub threads: usize,
    pub loop_lag_max_ms: u64,
    /// `normal`, `pressure` or `overload`.
    pub overload: &'static str,
}
