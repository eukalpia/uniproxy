//! Syslog log targets for UniProxy, modelled on HAProxy's `log` directive.
//!
//! The crate takes finished log messages (bytes plus level and time), renders them in the
//! requested format, and sends them to one or more targets: UDP, TCP with octet-counting
//! framing, unix datagram sockets, stdout/stderr, or an in-memory ring.
//!
//! Sending never waits for the network. UDP and unix datagrams use non-blocking sockets. TCP
//! and stdio hand frames to a worker thread through a bounded queue. Whenever a line
//! cannot be taken, the target counts it as dropped, and `LogTargets::stats` reports it.
//!
//! It also has what a syslog relay needs, but for the sockets: [`Framer`] cuts a stream into
//! messages, [`Received`] reads one, and [`LogTargets::relay`] passes it on with its own header.
//!
//! ```
//! use uniproxy_syslog::{Ident, Level, LogRecord, LogTargets, RingSet, Timestamp};
//!
//! let rings = RingSet::new();
//! let ring = rings.create("events", 4096).unwrap();
//! let mut targets = LogTargets::new(Ident {
//!     tag: "uniproxy".into(),
//!     hostname: Some("edge1".into()),
//!     pid: 7,
//!     tz_offset_secs: 0,
//! });
//! targets.add_line("ring@events format rfc5424 local0 info", &rings).unwrap();
//! let rec = LogRecord {
//!     level: Level::Info,
//!     timestamp: Timestamp::new(1_704_164_645, 123_456),
//!     tag: None,
//!     message: b"ready",
//!     sd: b"",
//! };
//! assert_eq!(targets.send(&rec), 1);
//! ```

#![forbid(unsafe_code)]
#![deny(clippy::print_stdout, clippy::print_stderr)]

mod directive;
mod error;
mod forward;
mod format;
mod framer;
mod ident;
mod message;
mod ring;
mod sample;
mod server;
mod targets;
mod transport;
mod types;

pub use directive::{DEFAULT_LEN, DEFAULT_PORT, Destination, LogDirective, MAX_LEN, MIN_LEN};
pub use error::Error;
pub use forward::{ForwardSpec, Forwarding, Proto, RECONNECT_PAUSE, forward};
pub use format::render_line;
pub use ident::{Ident, system_hostname};
pub use framer::{BadFrame, Framer, MAX_MESSAGE};
pub use message::{HostPolicy, Received, ReceivedTime};
pub use ring::{LINE_COST, ReadItem, Ring, RingReader, RingSet, RingSpec, RingStats};
pub use sample::{SampleSpec, Sampler};
pub use server::{Found, Server};
pub use targets::{DEFAULT_QUEUE_BYTES, LogRecord, LogTargets, TargetStats};
pub use types::{Facility, Format, Level, Timestamp};
