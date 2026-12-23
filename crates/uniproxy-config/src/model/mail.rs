//! E-mail alerts: the `mailers` sections and the `alerts` of a site, a route or a TCP listener.

use std::time::Duration;

use super::listen::Address;

/// A `mailers` section: the SMTP servers that alerts are sent to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailersDef {
    pub name: String,
    /// Each one gets every message. Names are resolved like the addresses of servers.
    pub servers: Vec<Address>,
    /// Time for a whole dialogue with one mail server. Default 10 s.
    pub timeout: Duration,
}

/// The syslog levels, from the most severe to the least. A message is sent when its level is at
/// most the configured one, as in HAProxy: `alert` sends the alerts of a server that goes down.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SyslogLevel {
    Emerg,
    Alert,
    Crit,
    Err,
    Warning,
    Notice,
    Info,
    Debug,
}

/// Where alerts of a proxy go. All fields are set: a proxy without them has no alerts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmailAlerts {
    /// Name of the `mailers` section.
    pub mailers: String,
    /// Envelope sender and the `From` header.
    pub from: String,
    /// Envelope recipients and the `To` header.
    pub to: Vec<String>,
    /// The most severe level that is sent. Default `alert`.
    pub level: SyslogLevel,
    /// `EHLO` name and the host part of `Message-ID`. `None`: the name of this machine.
    pub hostname: Option<String>,
    /// Where the reference to the `mailers` section was written (for errors found later).
    pub line: usize,
    pub col: usize,
}
