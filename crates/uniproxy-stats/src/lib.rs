//! Statistics for UniProxy, modelled on HAProxy's `show stat` and the promex
//! Prometheus exporter, with a hot path that costs a few plain memory operations.
//!
//! # Model
//!
//! A [`RegistryBuilder`] collects the frontends and backends known at config load and
//! assigns each a dense id. [`RegistryBuilder::build`] then fixes the layout for `N`
//! event-loop threads. Servers come and go while the proxy runs: each has a [`Tally`] of its
//! own, from [`Registry::add_server`].
//!
//! Each thread claims its [`ThreadStats`] handle once with [`Registry::thread`].
//! The handle writes only into its own copy of the `AtomicU64` slots. The copies are
//! 128-byte aligned, so two threads never share a cache line. Writes are
//! `load + store` with `Relaxed` ordering: each slot has exactly one writer, so no
//! locked read-modify-write is needed.
//!
//! [`Registry::snapshot`] sums the copies of all threads on demand. It runs on the
//! stats page or scrape path and never on the hot path. Reads are `Relaxed` too,
//! so a snapshot may mix moments across slots, but each counter is monotonic.
//!
//! Gauges (current sessions) are stored as wrapping `u64`. Per-thread values can
//! be negative when a close lands on a different thread than its open, yet the
//! wrapping sum is the correct `i64` total.
//!
//! Server state (up/down, weight, failed checks) is not counted here: whoever owns the
//! servers sets it with [`Tally::set_state`] before a snapshot.
//!
//! # Example
//!
//! ```
//! use std::time::Duration;
//! use uniproxy_stats::{RegistryBuilder, ServerState};
//!
//! let mut b = RegistryBuilder::new();
//! let site = b.frontend("site-a");
//! let pool = b.backend("pool");
//! let reg = b.build(1).unwrap();
//! let srv = reg.add_server(pool, "srv-1", false, ServerState::default()).unwrap();
//!
//! let ts = reg.thread(0).unwrap();
//! let now_ms = reg.now_ms();
//! ts.frontend(site).request(now_ms);
//! ts.server(&srv).connect_time(Duration::from_micros(800));
//!
//! let snap = reg.snapshot(now_ms);
//! assert_eq!(snap.frontends[0].requests_total, 1);
//! let mut prom = String::new();
//! snap.prometheus(&mut prom);
//! assert!(prom.contains("haproxy_frontend_http_requests_total"));
//! ```

#![forbid(unsafe_code)]
#![deny(clippy::print_stdout, clippy::print_stderr)]
#![warn(missing_docs)]

mod block;
mod clear;
mod csv;
pub mod errors;
mod hist;
mod json;
mod layout;
mod prometheus;
mod rate;
mod registry;
mod snapshot;
mod stats_file;
mod tally;
mod thread;

pub use hist::{BUCKETS, Histogram, bucket_upper_bound};
pub use stats_file::{MAX_FILE, preload};
pub use registry::{BackendId, BuildError, ClaimError, FrontendId, Registry, RegistryBuilder};
pub use snapshot::{BackendStats, FrontendStats, HTTP_CLASSES, ServerStats, Snapshot, Traffic};
pub use tally::{Admin, ServerState, Tally};
pub use thread::{BackendCounters, FrontendCounters, ThreadStats};
