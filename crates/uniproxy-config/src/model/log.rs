//! Журнал доступа и syslog.

use std::path::PathBuf;

use super::route::RuleText;

/// Журнал доступа.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogConfig {
    pub access: AccessLog,
    pub format: LogFormat,
    /// `tcp_format`: of the lines about connections of TCP listeners. Default: like `format`,
    /// and `tcplog` if that is a HAProxy format.
    pub tcp_format: LogFormat,
    /// `separate_errors`: lines about errors, timeouts, retries and answers 5xx go to `targets`
    /// with the level `err` instead of `info` (HAProxy `option log-separate-errors`).
    pub separate_errors: bool,
    /// `tag`: the syslog tag of every line sent to `targets`. Default `uniproxy`.
    pub tag: String,
    /// `targets`: syslog directives (HAProxy `log` syntax without the keyword), in the order
    /// written. Each access line goes to every target. The text is validated at load time.
    pub targets: Vec<RuleText>,
    /// `send_hostname`: the hostname field of the syslog header. Default: `run.node` if set,
    /// else the system name.
    pub send_hostname: SendHostname,
    /// `error_format`: the line of a connection that fails before any request: a TLS handshake
    /// or a PROXY header. `Default` is HAProxy's short line; `Json`; or a log-format string.
    pub error_format: LogFormat,
    /// `format_sd`: structured data of RFC 5424 for the syslog lines in the `rfc5424` format, a
    /// log-format string whose text starts with `[` (HAProxy `log-format-sd`). `None`: nil.
    pub format_sd: Option<String>,
    /// `to`: the named `loggers` that every line goes to, beside `targets`.
    pub to: Vec<RuleText>,
    /// `fields`: more fields of the lines in the format `json`: a name, and a log format for the value.
    pub fields: Vec<(String, RuleText)>,
}

/// The hostname field of the syslog header (HAProxy `log-send-hostname`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum SendHostname {
    /// `run.node` when it is set, otherwise the name of this computer.
    #[default]
    Default,
    /// No hostname: `localhost` in RFC 3164 and `-` in RFC 5424.
    Off,
    /// The name written in the configuration.
    Name(String),
}

/// Which connections of a TCP listener the access log tells about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpLogging {
    /// `log`: any at all. Default `true`.
    pub on: bool,
    /// `dontlog_normal`: not those that ended well (HAProxy `option dontlog-normal`).
    pub dontlog_normal: bool,
    /// `dontlog_null`: not those without a single byte from the client (`option dontlognull`):
    /// checks of a balancer in front of us, port scans.
    pub dontlog_null: bool,
}

impl Default for TcpLogging {
    fn default() -> TcpLogging {
        TcpLogging { on: true, dontlog_normal: false, dontlog_null: false }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccessLog {
    Stdout,
    Stderr,
    Off,
    File(PathBuf),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogFormat {
    Default,
    Json,
    /// Формат HAProxy `log-format` (8.2.6): `httplog`, `httpslog`, `tcplog`, `clf` или строка с
    /// `%`-псевдонимами.
    Haproxy(String),
}

impl LogFormat {
    /// The format for TCP listeners that goes with this one for sites.
    pub fn for_tcp(&self) -> LogFormat {
        match self {
            LogFormat::Haproxy(_) => LogFormat::Haproxy("tcplog".into()),
            same => same.clone(),
        }
    }
}

/// The log settings of one site or TCP listener: what its section says of `log`, `no log`,
/// `log-tag`, `log-format`, `error-log-format` and `log-format-sd`. A field that is not set comes
/// from the `log` block of the whole configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SiteLog {
    /// `no log`: the lines of this site are not written at all.
    pub off: bool,
    /// `log global` among the `log` lines: the access output and the global targets stay, and
    /// `targets` are added to them.
    pub global: bool,
    /// `log <target>` lines. Without `global` they replace the global targets and the access
    /// output for this site; with it they are added to them.
    pub targets: Vec<RuleText>,
    /// `log-tag`: the syslog tag of this site's lines.
    pub tag: Option<String>,
    /// `log-format`, or `option httplog` and the like: the line of this site.
    pub format: Option<LogFormat>,
    /// `error-log-format`.
    pub error_format: Option<LogFormat>,
    /// `log-format-sd`.
    pub format_sd: Option<String>,
    /// `to`: the named `loggers` that the lines go to, beside (or, without `global`, instead of)
    /// the `targets`.
    pub to: Vec<RuleText>,
    /// `fields`: beside those of the whole configuration, and instead of those with the same names.
    pub fields: Vec<(String, RuleText)>,
}

/// `log_profiles`: a named set of lines for `do-log profile <name>`, one for each rule set that
/// can ask for a line (HAProxy `log-profile`, `on <step>`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LogProfile {
    /// `tag`: the syslog tag of the lines of this profile, instead of the tag of the log they would
    /// have gone to. Lines still go to the writer of the log.
    pub tag: Option<String>,
    /// `http_request`: the line that `do-log` in `http-request` rules writes.
    pub request: Option<ProfileLine>,
    /// `http_response`: the line that `do-log` in `http-response` rules writes.
    pub response: Option<ProfileLine>,
    /// `http_after_response`: the line that `do-log` in `http-after-response` rules writes.
    pub after_response: Option<ProfileLine>,
    /// The steps of `steps: { <key>: {...} }`, each once: the lines that `do-log` writes at a step
    /// that is not one of the three above (see [`LogStep`]). `any` is the line for every step that
    /// has none of its own.
    pub steps: Vec<(LogStep, ProfileLine)>,
}

/// The steps of a log profile (configuration.txt, `log-profile`: `on <step>`), and the logging steps
/// of `log-steps` (accept, request, connect, response, close) that name the same things.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogStep {
    QuicInit,
    TcpReqConn,
    TcpReqSess,
    TcpReqCont,
    TcpResCont,
    HttpReq,
    HttpRes,
    HttpAfterRes,
    Accept,
    Request,
    Connect,
    Response,
    Close,
    Error,
    Any,
}

impl LogStep {
    /// Every step, in the order of their index.
    pub const ALL: [LogStep; 15] = [
        LogStep::QuicInit,
        LogStep::TcpReqConn,
        LogStep::TcpReqSess,
        LogStep::TcpReqCont,
        LogStep::TcpResCont,
        LogStep::HttpReq,
        LogStep::HttpRes,
        LogStep::HttpAfterRes,
        LogStep::Accept,
        LogStep::Request,
        LogStep::Connect,
        LogStep::Response,
        LogStep::Close,
        LogStep::Error,
        LogStep::Any,
    ];

    /// The index in [`LogStep::ALL`]: the slot of the step in a table.
    pub const fn index(self) -> usize {
        self as usize
    }

    /// The key of the step in the configuration.
    pub const fn key(self) -> &'static str {
        match self {
            LogStep::QuicInit => "quic_init",
            LogStep::TcpReqConn => "tcp_req_conn",
            LogStep::TcpReqSess => "tcp_req_sess",
            LogStep::TcpReqCont => "tcp_req_cont",
            LogStep::TcpResCont => "tcp_res_cont",
            LogStep::HttpReq => "http_request",
            LogStep::HttpRes => "http_response",
            LogStep::HttpAfterRes => "http_after_response",
            LogStep::Accept => "accept",
            LogStep::Request => "request",
            LogStep::Connect => "connect",
            LogStep::Response => "response",
            LogStep::Close => "close",
            LogStep::Error => "error",
            LogStep::Any => "any",
        }
    }
}

/// What a step of a profile does with the line: `drop` writes nothing, and `format` (when given)
/// replaces the line of the site.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProfileLine {
    pub drop: bool,
    pub format: Option<LogFormat>,
}
