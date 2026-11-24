//! Non-blocking access logging for UniProxy.
//!
//! Rule: a log call never slows a request down. This crate gives every event-loop
//! thread its own single-producer ring. A log call formats the line straight
//! into that ring and returns. One background writer thread drains all rings,
//! writes in large buffered chunks and flushes periodically. When a ring is
//! full the line is dropped and counted, which trades completeness under
//! overload for latency.
//!
//! ```
//! use std::time::{Duration, SystemTime};
//! use uniproxy_log::{AccessRecord, LogOptions, Logger, Sink, format_default};
//!
//! let logger = Logger::start(Sink::Discard, LogOptions::default());
//! let handle = logger.handle(); // create on the thread that logs, or move it there
//! let rec = AccessRecord {
//!     ts: SystemTime::now(),
//!     client: "192.0.2.1:5000".parse().unwrap(),
//!     frontend: "http-in",
//!     backend: "api",
//!     server: None,
//!     method: "GET",
//!     path: "/",
//!     status: 200,
//!     bytes_in: 0,
//!     bytes_out: 2,
//!     duration: Duration::from_micros(40),
//!     termination: "--",
//! };
//! handle.log(|lb| format_default(&rec, lb));
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod access;
mod line;
mod logger;
mod ring;

pub use access::{AccessRecord, format_default, format_json};
pub use line::LineBuf;
pub use logger::{LogOptions, Logger, Sink};
pub use ring::LogHandle;
