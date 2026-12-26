//! Non-blocking access logging for UniProxy.
//!
//! Rule: a log call never slows a request down. This crate gives every event-loop
//! thread its own single-producer ring. A log call formats the line straight
//! into that ring and returns. One background writer thread drains all rings,
//! writes in large buffered chunks and flushes periodically. When a ring is
//! full the line is dropped and counted, which trades completeness under
//! overload for latency.
//!
//! Access lines can also go to syslog targets (see [`syslog_targets`]). The writer thread
//! sends them without blocking: a target that cannot take a line counts a drop.
//!
//! ```
//! use std::time::{Duration, SystemTime};
//! use uniproxy_log::{AccessRecord, LogOptions, Logger, Request, Sink, format_default};
//!
//! let logger = Logger::try_start(Sink::Discard, LogOptions::default()).unwrap();
//! let handle = logger.handle(); // create on the thread that logs, or move it there
//! let rec = AccessRecord {
//!     ts: SystemTime::now(),
//!     client: "192.0.2.1:5000".parse().unwrap(),
//!     frontend: "http-in",
//!     backend: "api",
//!     server: None,
//!     request: Some(Request { method: "GET", path: "/", status: 200 }),
//!     bytes_in: 0,
//!     bytes_out: 2,
//!     datagrams: None,
//!     duration: Duration::from_micros(40),
//!     termination: "--",
//! };
//! handle.log(|lb| format_default(&rec, lb));
//! ```

#![forbid(unsafe_code)]
#![deny(clippy::print_stdout, clippy::print_stderr)]
#![warn(missing_docs)]

use std::sync::Arc;

mod access;
mod failure;
mod file;
mod line;
mod logger;
mod out;
mod ring;

pub use access::{AccessRecord, JSON_FIELDS, Request, format_default, format_json, format_json_with, is_anomaly, push_json_field};
pub use failure::{FailRecord, format_failure_default, format_failure_json, log_failure};
pub use line::LineBuf;
pub use logger::{LogOptions, Logger, Sink};
pub use ring::LogHandle;
pub use uniproxy_syslog::{
    Destination, ForwardSpec, Found, Framer, HostPolicy, Ident, Level, LogDirective, LogRecord, LogTargets, MAX_MESSAGE, Proto, ReadItem, Received, Ring, RingReader, RingSet, RingSpec, Server, TargetStats, Timestamp, forward,
};

/// The name of this computer for the syslog header, or `None` if it cannot be used there: a
/// header field holds printable ASCII without spaces.
pub fn system_hostname() -> Option<String> {
    let name = uniproxy_io::hostname()?;
    let ok = name.bytes().all(|b| (0x21..0x7f).contains(&b));
    ok.then(|| name.to_string())
}

/// Builds the syslog targets for a `log.targets` list: one `log` directive per item, without
/// the keyword. Every header carries `tag`, this process id, and the system hostname.
/// Times are UTC. Ring targets are refused here, since no ring exists.
pub fn syslog_targets<'a>(
    tag: &str,
    directives: impl IntoIterator<Item = &'a str>,
) -> Result<LogTargets, uniproxy_syslog::Error> {
    syslog_targets_as(tag, system_hostname(), directives)
}

/// As [`syslog_targets`], with the hostname of the header given: `run.node` when it is set.
pub fn syslog_targets_as<'a>(
    tag: &str,
    hostname: Option<String>,
    directives: impl IntoIterator<Item = &'a str>,
) -> Result<LogTargets, uniproxy_syslog::Error> {
    let directives: Vec<&str> = directives.into_iter().collect();
    for line in &directives {
        if matches!(LogDirective::parse(line)?.destination, Destination::Ring(_)) {
            return Err(uniproxy_syslog::Error::Config(format!("'{line}': ring targets are not available here")));
        }
    }
    syslog_targets_in(tag, hostname, &Around::default(), directives)
}

/// What the targets of a configuration are opened with.
#[derive(Default)]
pub struct Around {
    /// A `ring@` target writes to the ring of that name.
    pub rings: Arc<RingSet>,
    /// The addresses of the log servers with a name.
    pub names: Arc<Found>,
    /// A target that cannot be opened now is opened later, instead of being an error.
    pub patient: bool,
}

/// As [`syslog_targets_as`], with what the whole configuration has.
pub fn syslog_targets_in<'a>(
    tag: &str,
    hostname: Option<String>,
    around: &Around,
    directives: impl IntoIterator<Item = &'a str>,
) -> Result<LogTargets, uniproxy_syslog::Error> {
    let ident = Ident {
        tag: tag.to_string(),
        hostname,
        pid: std::process::id(),
        tz_offset_secs: 0,
    };
    let mut targets = LogTargets::new(ident).with_names(around.names.clone()).patient(around.patient);
    for line in directives {
        targets.add_line(line, &around.rings)?;
    }
    Ok(targets)
}
