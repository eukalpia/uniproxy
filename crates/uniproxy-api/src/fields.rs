//! The fields of `show info` and `show stat`, as HAProxy numbers and types them. A tool may go by the number of a
//! field, by its name, or by the type and the tags that the `typed` and `json` forms give, so these tables are those
//! of HAProxy's sources: `stat_cols_info` and `stats_fill_info` (`stats.c`), `stat_cols_px` and `stats_fill_*_line`
//! (`stats-proxy.c`). New fields come at the end only.

use crate::model::ProxyKind;

/// How a value is written: the word before it in the typed form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Type {
    U32,
    U64,
    S32,
    Str,
}

impl Type {
    pub fn name(self) -> &'static str {
        match self {
            Type::U32 => "u32",
            Type::U64 => "u64",
            Type::S32 => "s32",
            Type::Str => "str",
        }
    }
}

use Type::{S32, Str, U32, U64};

/// A field of `show info`.
#[derive(Debug, Clone, Copy)]
pub struct InfoField {
    pub name: &'static str,
    pub kind: Type,
    /// The letters of its origin, nature and scope (management.txt, 9.2).
    pub tags: &'static str,
    /// The tags with `float`, for those that are then a fraction.
    pub float: Option<&'static str>,
    pub about: &'static str,
}

/// A column of `show stat`.
#[derive(Debug, Clone, Copy)]
pub struct StatField {
    pub name: &'static str,
    pub kind: Type,
    tags: &'static str,
    /// HAProxy may keep it over a restart: the letter after the tags is `P`, otherwise `V`.
    pub is_kept: bool,
    pub about: &'static str,
}

impl StatField {
    /// The letters of its origin, nature and scope. Some are another thing for a backend.
    pub fn tags(&self, of: ProxyKind) -> &'static str {
        match (self.name, of) {
            ("act" | "bck" | "rate_max", ProxyKind::Backend) => "MGP",
            _ => self.tags,
        }
    }
}

const fn int(name: &'static str, kind: Type, tags: &'static str, about: &'static str) -> InfoField {
    InfoField { name, kind, tags, float: None, about }
}

const fn frac(name: &'static str, tags: &'static str, float: &'static str, about: &'static str) -> InfoField {
    InfoField { name, kind: U32, tags, float: Some(float), about }
}

const fn col(name: &'static str, kind: Type, tags: &'static str, about: &'static str) -> StatField {
    StatField { name, kind, tags, is_kept: false, about }
}

/// A counter, or a rate, that HAProxy may keep.
const fn kept(name: &'static str, kind: Type, tags: &'static str, about: &'static str) -> StatField {
    StatField { name, kind, tags, is_kept: true, about }
}

/// The fields of `show info`, by their numbers.
pub const INFO: &[InfoField] = &[
    int("Name", Str, "POS", "Product name"),
    int("Version", Str, "POS", "Product version"),
    int("Release_date", Str, "POS", "Date of latest source code update"),
    int("Nbthread", U32, "CGS", "Number of started threads (global.nbthread)"),
    int("Nbproc", U32, "CGS", "Number of started worker processes (historical, always 1)"),
    int("Process_num", U32, "KGP", "Relative worker process number (1)"),
    int("Pid", U32, "SGP", "This worker process identifier for the system"),
    int("Uptime", Str, "MDP", "How long ago this worker process was started (days+hours+minutes+seconds)"),
    frac("Uptime_sec", "MDP", "MDP", "How long ago this worker process was started (seconds)"),
    int("Memmax_MB", U32, "CLP", "Worker process's hard limit on memory usage in MB (-m on command line)"),
    int("PoolAlloc_MB", U32, "MGP", "Amount of memory allocated in pools (in MB)"),
    int("PoolUsed_MB", U32, "MGP", "Amount of pool memory currently used (in MB)"),
    int("PoolFailed", U32, "MCP", "Number of failed pool allocations since this worker was started"),
    int("Ulimit-n", U32, "CLP", "Hard limit on the number of per-process file descriptors"),
    int("Maxsock", U32, "CLP", "Hard limit on the number of per-process sockets"),
    int("Maxconn", U32, "CLP", "Hard limit on the number of per-process connections (configured or imposed by Ulimit-n)"),
    int("Hard_maxconn", U32, "CLP", "Hard limit on the number of per-process connections (imposed by Memmax_MB or Ulimit-n)"),
    int("CurrConns", U32, "MGP", "Current number of connections on this worker process"),
    int("CumConns", U32, "MCP", "Total number of connections on this worker process since started"),
    int("CumReq", U32, "MCP", "Total number of requests on this worker process since started"),
    int("MaxSslConns", U32, "MMP", "Hard limit on the number of per-process SSL endpoints (front+back), 0=unlimited"),
    int("CurrSslConns", U32, "MGP", "Current number of SSL endpoints on this worker process (front+back)"),
    int("CumSslConns", U32, "MCP", "Total number of SSL endpoints on this worker process since started (front+back)"),
    int("Maxpipes", U32, "CLP", "Hard limit on the number of pipes for splicing, 0=unlimited"),
    int("PipesUsed", U32, "MGP", "Current number of pipes in use in this worker process"),
    int("PipesFree", U32, "MGP", "Current number of allocated and available pipes in this worker process"),
    frac("ConnRate", "MRP", "MRP", "Number of front connections created on this worker process over the last second"),
    int("ConnRateLimit", U32, "CLP", "Hard limit for ConnRate (global.maxconnrate)"),
    int("MaxConnRate", U32, "MMP", "Highest ConnRate reached on this worker process since started (in connections per second)"),
    frac("SessRate", "MRP", "MRP", "Number of sessions created on this worker process over the last second"),
    int("SessRateLimit", U32, "CLP", "Hard limit for SessRate (global.maxsessrate)"),
    int("MaxSessRate", U32, "MRP", "Highest SessRate reached on this worker process since started (in sessions per second)"),
    frac("SslRate", "MRP", "MRP", "Number of SSL connections created on this worker process over the last second"),
    int("SslRateLimit", U32, "CLP", "Hard limit for SslRate (global.maxsslrate)"),
    int("MaxSslRate", U32, "MMP", "Highest SslRate reached on this worker process since started (in connections per second)"),
    frac("SslFrontendKeyRate", "MGP", "MRP", "Number of SSL keys created on frontends in this worker process over the last second"),
    int("SslFrontendMaxKeyRate", U32, "MMP", "Highest SslFrontendKeyRate reached on this worker process since started (in SSL keys per second)"),
    frac("SslFrontendSessionReuse_pct", "MGP", "MRP", "Percent of frontend SSL connections which did not require a new key"),
    frac("SslBackendKeyRate", "MRP", "MRP", "Number of SSL keys created on backends in this worker process over the last second"),
    int("SslBackendMaxKeyRate", U32, "MMP", "Highest SslBackendKeyRate reached on this worker process since started (in SSL keys per second)"),
    int("SslCacheLookups", U32, "MCP", "Total number of SSL session ID lookups in the SSL session cache on this worker since started"),
    int("SslCacheMisses", U32, "MCP", "Total number of SSL session ID lookups that didn't find a session in the SSL session cache on this worker since started"),
    frac("CompressBpsIn", "MRP", "MRP", "Number of bytes submitted to the HTTP compressor in this worker process over the last second"),
    frac("CompressBpsOut", "MRP", "MRP", "Number of bytes emitted by the HTTP compressor in this worker process over the last second"),
    int("CompressBpsRateLim", U32, "CLP", "Limit of CompressBpsOut beyond which HTTP compression is automatically disabled"),
    int("ZlibMemUsage", U32, "MGP", "Amount of memory currently used by HTTP compression on the current worker process (in bytes)"),
    int("MaxZlibMemUsage", U32, "CLP", "Limit on the amount of memory used by HTTP compression above which it is automatically disabled (in bytes, see global.maxzlibmem)"),
    int("Tasks", U32, "MGP", "Total number of tasks in the current worker process (active + sleeping)"),
    int("Run_queue", U32, "MGP", "Total number of active tasks+tasklets in the current worker process"),
    int("Idle_pct", U32, "MaP", "Percentage of last second spent waiting in the current worker thread"),
    int("node", Str, "COS", "Node name (global.node)"),
    int("description", Str, "COS", "Node description (global.description)"),
    int("Stopping", U32, "MGP", "1 if the worker process is currently stopping, otherwise zero"),
    int("Jobs", U32, "MGP", "Current number of active jobs on the current worker process (frontend connections, master connections, listeners)"),
    int("Unstoppable Jobs", U32, "MGP", "Current number of unstoppable jobs on the current worker process (master connections)"),
    int("Listeners", U32, "MGP", "Current number of active listeners on the current worker process"),
    int("ActivePeers", U32, "MGP", "Current number of verified active peers connections on the current worker process"),
    int("ConnectedPeers", U32, "MGP", "Current number of peers having passed the connection step on the current worker process"),
    int("DroppedLogs", U32, "MGP", "Total number of dropped logs for current worker process since started"),
    int("BusyPolling", U32, "MGP", "1 if busy-polling is currently in use on the worker process, otherwise zero (config.busy-polling)"),
    int("FailedResolutions", U32, "MGP", "Total number of failed DNS resolutions in current worker process since started"),
    int("TotalBytesOut", U64, "MGP", "Total number of bytes emitted by current worker process since started"),
    int("TotalSplicedBytesOut", U64, "MGP", "Total number of bytes emitted by current worker process through a kernel pipe since started"),
    int("BytesOutRate", U64, "MRP", "Number of bytes emitted by current worker process over the last second"),
    int("DebugCommandsIssued", U32, "MGP", "Number of debug commands issued on this process (anything > 0 is unsafe)"),
    int("CumRecvLogs", U32, "MCP", "Total number of log messages received by log-forwarding listeners on this worker process since started"),
    int("Build info", Str, "POS", "Build info"),
    int("Memmax_bytes", U32, "CLP", "Worker process's hard limit on memory usage in bytes (-m on command line)"),
    int("PoolAlloc_bytes", U64, "MGP", "Amount of memory allocated in pools (in bytes)"),
    int("PoolUsed_bytes", U64, "MGP", "Amount of pool memory currently used (in bytes)"),
    frac("Start_time_sec", "MDP", "MDP", "Start time in seconds"),
    int("Tainted", Str, "SGP", "Experimental features used"),
    int("TotalWarnings", U32, "MCP", "Total warnings issued"),
    int("MaxconnReached", U32, "MCP", "Number of times an accepted connection resulted in Maxconn being reached"),
    int("BootTime_ms", U32, "MDP", "How long ago it took to parse and process the config before being ready (milliseconds)"),
    int("Niced_tasks", U32, "MGP", "Total number of active tasks+tasklets in the current worker process (Run_queue) that are niced"),
    int("CurrStreams", U64, "MGP", "Current number of streams on this worker process"),
    int("CumStreams", U64, "MGP", "Total number of streams created on this worker process since started"),
    int("BlockedTrafficWarnings", U32, "MGP", "Total number of warnings issued about traffic being blocked by too slow a task"),
    int("PatternsAdded", U64, "MGP", "Total number of patterns added (acl/map entries)"),
    int("PatternsFreed", U64, "MGP", "Total number of patterns freed (acl/map entries)"),
    int("NbThreadGroups", U32, "CGS", "Number of started thread groups (global.thread-groups)"),
    int("Master_id", Str, "COS", "Unique identifier of the master process, preserved across reloads (master-worker mode only)"),
    int("Worker_id", Str, "COS", "Unique identifier of this worker process, renewed on each reload unless set with global 'worker-id'"),
    int("FipsMode", U32, "SGP", "1 if the loaded SSL library is currently running in FIPS mode, otherwise zero"),
    // Of UniProxy: the numbers before it are those of HAProxy.
    int("CumIdleConnsEvicted", U64, "MCP", "Number of resting connections that were ended because all places were taken"),
];

/// The columns of `show stat`, by their numbers.
pub const STAT: &[StatField] = &[
    col("pxname", Str, "KNS", "Proxy name"),
    col("svname", Str, "KNS", "Server name"),
    col("qcur", U32, "MGP", "Number of current queued connections"),
    col("qmax", U32, "MMP", "Highest value of queued connections encountered since process started"),
    col("scur", U32, "MGP", "Number of current sessions on the frontend, backend or server"),
    col("smax", U32, "MMP", "Highest value of current sessions encountered since process started"),
    col("slim", U32, "CLP", "Frontend/listener/server's maxconn, backend's fullconn"),
    kept("stot", U64, "MCP", "Total number of sessions since process started"),
    kept("bin", U64, "MCP", "Total number of request bytes since process started"),
    kept("bout", U64, "MCP", "Total number of response bytes since process started"),
    kept("dreq", U64, "MCP", "Total number of denied requests since process started"),
    kept("dresp", U64, "MCP", "Total number of denied responses since process started"),
    kept("ereq", U64, "MCP", "Total number of invalid requests since process started"),
    kept("econ", U64, "MCP", "Total number of failed connections to server since the worker process started"),
    kept("eresp", U64, "MCP", "Total number of invalid responses since the worker process started"),
    kept("wretr", U64, "MCP", "Total number of server connection retries since the worker process started"),
    kept("wredis", U64, "MCP", "Total number of server redispatches due to connection failures since the worker process started"),
    col("status", Str, "SGP", "Frontend/listen status: OPEN/WAITING/FULL/STOP; backend: UP/DOWN; server: last check status"),
    col("weight", U32, "MaP", "Server's effective weight, or sum of active servers' effective weights for a backend"),
    col("act", U32, "SGP", "Total number of active UP servers with a non-zero weight"),
    col("bck", U32, "SGP", "Total number of backup UP servers with a non-zero weight"),
    kept("chkfail", U64, "MCP", "Total number of failed individual health checks per server/backend, since the worker process started"),
    kept("chkdown", U64, "MCP", "Total number of failed checks causing UP to DOWN server transitions, per server/backend, since the worker process started"),
    kept("lastchg", U32, "MAP", "How long ago the last server state changed, in seconds"),
    col("downtime", U32, "MCP", "Total time spent in DOWN state, for server or backend"),
    col("qlimit", U32, "CGS", "Limit on the number of connections in queue, for servers only (maxqueue argument)"),
    col("pid", U32, "KGP", "Relative worker process number (1)"),
    col("iid", U32, "KGS", "Frontend or Backend numeric identifier ('id' setting)"),
    col("sid", U32, "KGS", "Server numeric identifier ('id' setting)"),
    col("throttle", U32, "MaP", "Throttling ratio applied to a server's maxconn and weight during the slowstart period (0 to 100%)"),
    kept("lbtot", U64, "MCP", "Total number of requests routed by load balancing since the worker process started (ignores queue pop and stickiness)"),
    col("tracked", Str, "CNS", "Name of the other server this server tracks for its state"),
    col("type", U32, "CGS", "Type of the object (Listener, Frontend, Backend, Server)"),
    kept("rate", U32, "MRP", "Total number of sessions processed by this object over the last second (sessions for listeners/frontends, requests for backends/servers)"),
    col("rate_lim", U32, "CLP", "Limit on the number of sessions accepted in a second (frontend only, 'rate-limit sessions' setting)"),
    col("rate_max", U32, "MMP", "Highest value of sessions per second observed since the worker process started"),
    col("check_status", Str, "MOP", "Status report of the server's latest health check, prefixed with '*' if a check is currently in progress"),
    col("check_code", U32, "MOP", "HTTP/SMTP/LDAP status code reported by the latest server health check"),
    col("check_duration", U64, "MDP", "Total duration of the latest server health check, in milliseconds"),
    kept("hrsp_1xx", U64, "MCP", "Total number of HTTP responses with status 100-199 returned by this object since the worker process started"),
    kept("hrsp_2xx", U64, "MCP", "Total number of HTTP responses with status 200-299 returned by this object since the worker process started"),
    kept("hrsp_3xx", U64, "MCP", "Total number of HTTP responses with status 300-399 returned by this object since the worker process started"),
    kept("hrsp_4xx", U64, "MCP", "Total number of HTTP responses with status 400-499 returned by this object since the worker process started"),
    kept("hrsp_5xx", U64, "MCP", "Total number of HTTP responses with status 500-599 returned by this object since the worker process started"),
    kept("hrsp_other", U64, "MCP", "Total number of HTTP responses with status <100, >599 returned by this object since the worker process started (error -1 included)"),
    kept("hanafail", U64, "MCP", "Total number of failed checks caused by an 'on-error' directive after an 'observe' condition matched"),
    kept("req_rate", U32, "MRP", "Number of HTTP requests processed over the last second on this object"),
    col("req_rate_max", U32, "MMP", "Highest value of http requests observed since the worker process started"),
    kept("req_tot", U64, "MCP", "Total number of HTTP requests processed by this object since the worker process started"),
    kept("cli_abrt", U64, "MCP", "Total number of requests or connections aborted by the client since the worker process started"),
    kept("srv_abrt", U64, "MCP", "Total number of requests or connections aborted by the server since the worker process started"),
    kept("comp_in", U64, "MCP", "Total number of bytes submitted to the HTTP compressor for this object since the worker process started"),
    kept("comp_out", U64, "MCP", "Total number of bytes emitted by the HTTP compressor for this object since the worker process started"),
    kept("comp_byp", U64, "MCP", "Total number of bytes that bypassed HTTP compression for this object since the worker process started (CPU/memory/bandwidth limitation)"),
    kept("comp_rsp", U64, "MCP", "Total number of HTTP responses that were compressed for this object since the worker process started"),
    kept("lastsess", S32, "MAP", "How long ago some traffic was seen on this object on this worker process, in seconds"),
    col("last_chk", Str, "MOP", "Short description of the latest health check report for this server (see also check_desc)"),
    col("last_agt", Str, "MOP", "Short description of the latest agent check report for this server (see also agent_desc)"),
    col("qtime", U32, "MaP", "Time spent in the queue, in milliseconds, averaged over the 1024 last requests (backend/server)"),
    col("ctime", U32, "MaP", "Time spent waiting for a connection to complete, in milliseconds, averaged over the 1024 last requests (backend/server)"),
    col("rtime", U32, "MaP", "Time spent waiting for a server response, in milliseconds, averaged over the 1024 last requests (backend/server)"),
    col("ttime", U32, "MaP", "Total request+response time (request+queue+connect+response+processing), in milliseconds, averaged over the 1024 last requests (backend/server)"),
    col("agent_status", Str, "MOP", "Status report of the server's latest agent check, prefixed with '*' if a check is currently in progress"),
    col("agent_code", U32, "MOP", "Status code reported by the latest server agent check"),
    col("agent_duration", U64, "MDP", "Total duration of the latest server agent check, in milliseconds"),
    col("check_desc", Str, "MOP", "Textual description of the latest health check report for this server"),
    col("agent_desc", Str, "MOP", "Textual description of the latest agent check report for this server"),
    col("check_rise", U32, "CGS", "Number of successful health checks before declaring a server UP (server 'rise' setting)"),
    col("check_fall", U32, "CGS", "Number of failed health checks before declaring a server DOWN (server 'fall' setting)"),
    col("check_health", U32, "CGS", "Current server health check level (0..fall-1=DOWN, fall..rise-1=UP)"),
    col("agent_rise", U32, "CGS", "Number of successful agent checks before declaring a server UP (server 'rise' setting)"),
    col("agent_fall", U32, "CGS", "Number of failed agent checks before declaring a server DOWN (server 'fall' setting)"),
    col("agent_health", U32, "CGS", "Current server agent check level (0..fall-1=DOWN, fall..rise-1=UP)"),
    col("addr", Str, "CGS", "Server's address:port, shown only if show-legends is set, or at levels oper/admin for the CLI"),
    col("cookie", Str, "CNS", "Backend's cookie name or Server's cookie value, shown only if show-legends is set, or at levels oper/admin for the CLI"),
    col("mode", Str, "CGS", "'mode' setting (tcp/http/health/cli/spop)"),
    col("algo", Str, "CGS", "Backend's load balancing algorithm, shown only if show-legends is set, or at levels oper/admin for the CLI"),
    kept("conn_rate", U32, "MRP", "Number of new connections accepted over the last second on the frontend for this worker process"),
    col("conn_rate_max", U32, "MMP", "Highest value of connections per second observed since the worker process started"),
    kept("conn_tot", U64, "MCP", "Total number of new connections accepted on this frontend since the worker process started"),
    kept("intercepted", U64, "MCP", "Total number of HTTP requests intercepted on the frontend (redirects/stats/services) since the worker process started"),
    kept("dcon", U64, "MCP", "Total number of incoming connections blocked on a listener/frontend by a tcp-request connection rule since the worker process started"),
    kept("dses", U64, "MCP", "Total number of incoming sessions blocked on a listener/frontend by a tcp-request connection rule since the worker process started"),
    kept("wrew", U64, "MCP", "Total number of failed HTTP header rewrites since the worker process started"),
    kept("connect", U64, "MCP", "Total number of outgoing connection attempts on this backend/server since the worker process started"),
    kept("reuse", U64, "MCP", "Total number of reused connection on this backend/server since the worker process started"),
    kept("cache_lookups", U64, "MCP", "Total number of HTTP requests looked up in the cache on this frontend/backend since the worker process started"),
    kept("cache_hits", U64, "MCP", "Total number of HTTP requests not found in the cache on this frontend/backend since the worker process started"),
    col("srv_icur", U32, "MGP", "Current number of idle connections available for reuse on this server"),
    col("src_ilim", U32, "CLP", "Limit on the number of available idle connections on this server (server 'pool_max_conn' directive)"),
    col("qtime_max", U32, "MMP", "Maximum observed time spent in the queue, in milliseconds (backend/server)"),
    col("ctime_max", U32, "MMP", "Maximum observed time spent waiting for a connection to complete, in milliseconds (backend/server)"),
    col("rtime_max", U32, "MMP", "Maximum observed time spent waiting for a server response, in milliseconds (backend/server)"),
    col("ttime_max", U32, "MMP", "Maximum observed total request+response time (request+queue+connect+response+processing), in milliseconds (backend/server)"),
    kept("eint", U64, "MCP", "Total number of internal errors since process started"),
    col("idle_conn_cur", U32, "MGP", "Current number of unsafe idle connections"),
    col("safe_conn_cur", U32, "MGP", "Current number of safe idle connections"),
    col("used_conn_cur", U32, "MGP", "Current number of connections in use"),
    col("need_conn_est", U32, "MGP", "Estimated needed number of connections"),
    col("uweight", U32, "MaP", "Server's user weight, or sum of active servers' user weights for a backend"),
    col("agg_server_status", U32, "MGP", "Backend's aggregated gauge of servers' status"),
    col("agg_server_check_status", U32, "MGP", "[DEPRECATED] Backend's aggregated gauge of servers' status"),
    col("agg_check_status", U32, "MGP", "Backend's aggregated gauge of servers' state check status"),
    col("srid", U32, "MCP", "Server id revision, to prevent server id reuse mixups"),
    col("sess_other", U64, "MCP", "Total number of sessions other than HTTP since process started"),
    kept("h1sess", U64, "MCP", "Total number of HTTP/1 sessions since process started"),
    kept("h2sess", U64, "MCP", "Total number of HTTP/2 sessions since process started"),
    kept("h3sess", U64, "MCP", "Total number of HTTP/3 sessions since process started"),
    kept("req_other", U64, "MCP", "Total number of sessions other than HTTP processed by this object since the worker process started"),
    kept("h1req", U64, "MCP", "Total number of HTTP/1 sessions processed by this object since the worker process started"),
    kept("h2req", U64, "MCP", "Total number of hTTP/2 sessions processed by this object since the worker process started"),
    kept("h3req", U64, "MCP", "Total number of HTTP/3 sessions processed by this object since the worker process started"),
    col("proto", Str, "SGP", "Protocol"),
    col("priv_idle_cur", U32, "MGP", "Current number of private idle connections"),
    kept("reqbin", U64, "MCP", "Total number of request bytes received since process started"),
    kept("reqbout", U64, "MCP", "Total number of request bytes sent since process started"),
    kept("resbin", U64, "MCP", "Total number of response bytes received since process started"),
    kept("resbout", U64, "MCP", "Total number of response bytes sent since process started"),
    kept("cache_hint_hits", U64, "MCP", "Total number of HTTP requests for which a 103 Early Hints response was emitted from the cache on this frontend/backend since the worker process started"),
];
