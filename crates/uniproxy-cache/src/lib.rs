//! Sans-IO HTTP response cache, modelled on HAProxy's `cache` section.
//!
//! The crate never touches a socket. The HTTP layer feeds it request and response
//! heads and body chunks, and gets back decisions and cached bytes.
//!
//! Thread model: a [`Cache`] belongs to one thread (it is `!Send`). Thread-per-core
//! means every worker owns its own cache, so no lock is ever taken on the hot path.
//! See `docs/learn/19-cache.md` for the reasoning.

#![forbid(unsafe_code)]
#![deny(clippy::print_stdout, clippy::print_stderr)]

mod cache;
mod config;
mod date;
mod dump;
mod forgotten;
mod headers;
mod key;
mod policy;
mod store;
mod view;

pub use cache::{Cache, Lookup, Stats, StoreTicket, Writer};
pub use config::{CacheConfig, ConfigError};
pub use date::{format_http_date, parse_http_date};
pub use dump::{Dump, DumpEntry, dump_mine, register};
pub use forgotten::Forgotten;
pub use view::{CachedResponse, Header, RequestView, ResponseView};
