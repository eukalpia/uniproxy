//! uniproxy-stick: HAProxy-style stick tables.
//!
//! Three layers:
//! - [`FreqCounter`]: lock-free sliding-window event rate, HAProxy's two-bucket `freq_ctr`,
//!   with the flapping correction of its read path ([`FreqCounter::read_rate`]).
//! - [`StickTable`]: a schema-driven table ([`TableSchema`]). Keys are normalised per
//!   [`KeyType`]; entries store the configured HAProxy data types ([`DataType`]); there is
//!   expiry, a size limit with `nopurge`, and an id-ordered update log for peers.
//! - [`Table`] and [`RateLimiter`]: the fixed-shape table behind the HTTP rate limiter.
//!
//! See `docs/learn/28-stick-tables.md` for the data types, the rate math, the sharing across
//! threads, and what peers needs.
#![forbid(unsafe_code)]
#![deny(clippy::print_stdout, clippy::print_stderr)]
#![warn(missing_docs)]

mod data;
mod error;
mod filter;
mod freq;
mod key;
mod limit;
mod log;
mod schema;
mod shard;
mod stick;
mod table;

pub use data::{DATA_TYPE_COUNT, DataType, StdType, Value};
pub use error::{FilterError, KeyError, SchemaError, StickError};
pub use filter::{Condition, Filter, Op};
pub use freq::{FreqCounter, FreqSnapshot};
pub use key::Key;
pub use limit::{DEFAULT_MAX_ENTRIES, Decision, RateLimiter};
pub use schema::{KeyType, TableSchema};
pub use stick::{RemoteUpdate, RemoteValue, StickEntry, StickTable, TableOptions, TrackGuard, UpdateRecord};
pub use table::{ConnGuard, Entry, StickKey, Table, TableConfig};
