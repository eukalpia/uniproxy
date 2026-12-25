//! `LogTargets`: several `log` directives that all receive the same record.

use std::net::UdpSocket;
use std::sync::Arc;

use crate::directive::{Destination, LogDirective};
use crate::error::Error;
use crate::format::{render_line, render_received, strip_trailing_lf_nul};
use crate::ident::Ident;
use crate::message::Received;
use crate::ring::RingSet;
use crate::sample::Sampler;
use crate::transport::{
    Connect, Counters, Framing, Queue, StderrConnect, StdoutConnect, TcpConnect, Transport,
};
use crate::types::{Level, Timestamp};

/// Default bound on the bytes queued for a TCP or stdio target (1 MiB).
pub const DEFAULT_QUEUE_BYTES: usize = 1 << 20;

/// One log message as the caller produced it. The line is rendered per target.
#[derive(Debug, Clone, Copy)]
pub struct LogRecord<'a> {
    pub level: Level,
    pub timestamp: Timestamp,
    /// Overrides `Ident::tag` for this record, like HAProxy's per-proxy `log-tag`.
    pub tag: Option<&'a str>,
    /// Message bytes. Trailing LF and NUL bytes are removed, as HAProxy does. Empty
    /// messages are not sent.
    pub message: &'a [u8],
    /// Structured data of RFC 5424, such as `[id@1 k="v"]`, written by `log-format-sd`.
    /// Empty means nil. Only the RFC 5424 format writes it.
    pub sd: &'a [u8],
}

/// Snapshot of one target's counters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetStats {
    /// The target as written in the directive.
    pub name: String,
    /// Lines written, or queued for writing.
    pub sent: u64,
    /// Lines refused because a queue was full, a lock was contended, or a datagram hit EAGAIN.
    pub dropped: u64,
    /// Failed sends and connection attempts.
    pub errors: u64,
}

struct Target {
    directive: LogDirective,
    sampler: Option<Sampler>,
    transport: Transport,
    counters: Arc<Counters>,
}

/// A set of log targets sharing one `Ident` (tag, hostname, pid, timezone).
pub struct LogTargets {
    ident: Ident,
    queue_limit: usize,
    targets: Vec<Target>,
}

impl LogTargets {
    /// Before the process ends: what is queued goes out, if the servers take it at once. Nothing more
    /// is taken.
    pub fn finish(&self) {
        for target in &self.targets {
            if let Transport::Queued { queue, .. } = &target.transport {
                queue.finish();
            }
        }
    }

    pub fn new(ident: Ident) -> LogTargets {
        LogTargets {
            ident,
            queue_limit: DEFAULT_QUEUE_BYTES,
            targets: Vec::new(),
        }
    }

    /// Byte bound for the queues of targets added after this call.
    pub fn with_queue_limit(mut self, bytes: usize) -> LogTargets {
        self.queue_limit = bytes;
        self
    }

    pub fn ident(&self) -> &Ident {
        &self.ident
    }

    pub fn len(&self) -> usize {
        self.targets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.targets.is_empty()
    }

    /// Parses one directive (the text after `log`) and adds it.
    pub fn add_line(&mut self, line: &str, rings: &RingSet) -> Result<(), Error> {
        self.add(LogDirective::parse(line)?, rings)
    }

    /// Adds a parsed directive. Opens its socket, or starts its worker thread. Resolves
    /// `ring@` names against `rings`.
    pub fn add(&mut self, mut directive: LogDirective, rings: &RingSet) -> Result<(), Error> {
        // A ring with a format of its own writes its lines in that format.
        if let Destination::Ring(name) = &directive.destination
            && let Some(format) = rings.get(name).and_then(|r| r.format())
        {
            directive.format = format;
            directive.format_given = true;
        }
        let counters = Arc::new(Counters::default());
        let transport = match &directive.destination {
            Destination::Udp(dest) => {
                let bind = if dest.is_ipv4() {
                    "0.0.0.0:0"
                } else {
                    "[::]:0"
                };
                let socket = UdpSocket::bind(bind)?;
                socket.set_nonblocking(true)?;
                Transport::Udp {
                    socket,
                    dest: *dest,
                }
            }
            #[cfg(unix)]
            Destination::Unix(path) => {
                let socket = std::os::unix::net::UnixDatagram::unbound()?;
                socket.set_nonblocking(true)?;
                Transport::Unix {
                    socket,
                    path: path.clone(),
                }
            }
            #[cfg(not(unix))]
            Destination::Unix(_) => {
                return Err(Error::Config(
                    "unix sockets are not supported on this platform".into(),
                ));
            }
            Destination::Tcp(addrs) => {
                let connect: Box<dyn Connect> = Box::new(TcpConnect {
                    addrs: addrs.clone(),
                });
                stream_transport(
                    &directive,
                    self.queue_limit,
                    connect,
                    &counters,
                    Framing::OctetCount,
                )?
            }
            Destination::Stdout => {
                let connect: Box<dyn Connect> = Box::new(StdoutConnect);
                stream_transport(
                    &directive,
                    self.queue_limit,
                    connect,
                    &counters,
                    Framing::Lf,
                )?
            }
            Destination::Stderr => {
                let connect: Box<dyn Connect> = Box::new(StderrConnect);
                stream_transport(
                    &directive,
                    self.queue_limit,
                    connect,
                    &counters,
                    Framing::Lf,
                )?
            }
            Destination::Ring(name) => Transport::Ring(
                rings
                    .get(name)
                    .ok_or_else(|| Error::NoSuchRing(name.clone()))?,
            ),
        };
        let sampler = directive.sample.clone().map(Sampler::new);
        self.targets.push(Target {
            directive,
            sampler,
            transport,
            counters,
        });
        Ok(())
    }

    /// Sends one record to every target that accepts it. Returns how many targets sent or
    /// queued it. Never blocks: a target that cannot take the line counts a drop.
    ///
    /// Order of checks, as in HAProxy's `process_send_log`: the level filter first, then
    /// the sampler (so filtered messages do not use up sample slots), then the empty check.
    pub fn send(&self, rec: &LogRecord<'_>) -> usize {
        self.emit(Some(rec.level), rec.message, |directive| render_line(directive, &self.ident, rec))
    }

    /// Passes a received message on to every target that accepts it, as [`LogTargets::send`]
    /// does with one of our own; one without a priority passes every level filter. `host` takes
    /// the place of its host name; `now` is the time that is written if the message has none.
    pub fn relay(&self, got: &Received<'_>, host: &[u8], now: Timestamp) -> usize {
        self.emit(got.priority.map(|(_, level)| level), got.text, |directive| render_received(directive, &self.ident, got, host, now))
    }

    fn emit(&self, level: Option<Level>, message: &[u8], line: impl Fn(&LogDirective) -> Vec<u8>) -> usize {
        let mut accepted = 0;
        for target in &self.targets {
            if level.is_some_and(|l| l > target.directive.level) {
                continue;
            }
            if target.sampler.as_ref().is_some_and(|s| !s.admit()) {
                continue;
            }
            if strip_trailing_lf_nul(message).is_empty() {
                continue;
            }
            let line = line(&target.directive);
            if target.transport.emit(&line, &target.counters) {
                accepted += 1;
            }
        }
        accepted
    }

    /// Counters of every target, in the order they were added.
    pub fn stats(&self) -> Vec<TargetStats> {
        self.targets
            .iter()
            .map(|t| {
                let (sent, dropped, errors) = t.counters.snapshot();
                TargetStats {
                    name: t.directive.text.clone(),
                    sent,
                    dropped,
                    errors,
                }
            })
            .collect()
    }
}

fn stream_transport(
    directive: &LogDirective,
    queue_limit: usize,
    connect: Box<dyn Connect>,
    counters: &Arc<Counters>,
    framing: Framing,
) -> Result<Transport, Error> {
    let name = format!("syslog-{}", directive.text);
    let queue = Queue::spawn(name, queue_limit, connect, Arc::clone(counters))?;
    Ok(Transport::Queued { queue, framing })
}
