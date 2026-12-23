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
