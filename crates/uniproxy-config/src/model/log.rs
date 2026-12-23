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
}
