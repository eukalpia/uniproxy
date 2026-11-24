//! uniproxy-stick: HAProxy-style stick tables for rate limiting and connection tracking.
//!
//! Three layers:
//! - [`FreqCounter`]: lock-free sliding-window event rate (HAProxy's two-bucket `freq_ctr`).
//! - [`Table`]: sharded, size-bounded, expiring map from key to [`Entry`], shared by all threads.
//! - [`RateLimiter`]: `N/period per key` decision on top of a table.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod freq;
mod limit;
mod table;

pub use freq::FreqCounter;
pub use limit::{DEFAULT_MAX_ENTRIES, Decision, RateLimiter};
pub use table::{ConnGuard, Entry, StickKey, Table, TableConfig};
