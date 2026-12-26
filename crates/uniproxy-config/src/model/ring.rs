//! Кольцевые буферы журнала (`rings`, HAProxy `ring`).

use std::time::Duration;

use uniproxy_syslog::{Format, Server};

/// `rings: { <имя>: { description, format, maxlen, size, timeouts, servers } }`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RingDef {
    pub name: String,
    /// Shown by `show events`. By default the name.
    pub description: String,
    /// The format of the lines in the ring. `None`: the format of the `log` target that writes them.
    pub format: Option<Format>,
    /// Lines longer than this are cut to it. `None`: not cut.
    pub maxlen: Option<usize>,
    /// Payload bytes of the ring: the older lines go when the newer ones need room.
    pub size: usize,
    /// `timeouts.connect`: for a connection to one of `servers`.
    pub connect: Duration,
    /// `timeouts.server`: a write to a server that takes longer drops the connection.
    pub server: Duration,
    pub servers: Vec<RingServer>,
    pub file: String,
    pub line: usize,
}

/// `servers: { <имя>: { address, log_proto, max_reuse } }`: a syslog server that gets the lines of the ring.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RingServer {
    pub name: String,
    /// `address`: a name is looked up when the process starts.
    pub server: Server,
    pub proto: LogProto,
    /// После стольких строк сверх первой соединение закрывается и открывается новое. `None`: без лимита.
    pub max_reuse: Option<u32>,
    pub file: String,
    pub line: usize,
}

/// How lines are framed on a connection to a syslog server (HAProxy `log-proto`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogProto {
    /// One line per LF (HAProxy `legacy`).
    Legacy,
    /// RFC 6587 octet counting (HAProxy `octet-count`).
    OctetCount,
}

impl RingDef {
    pub const DEFAULT_SIZE: usize = 16384;
    /// В меньшем буфере нет места и для нескольких строк.
    pub const MIN_SIZE: u64 = 1024;
    pub const DEFAULT_TIMEOUT_CONNECT: Duration = Duration::from_secs(1);
    pub const DEFAULT_TIMEOUT_SERVER: Duration = Duration::from_secs(5);
}
