//! Sans-IO HTTP response cache, modelled on HAProxy's `cache` section.
//!
//! The crate never touches a socket. The HTTP layer feeds it request and response
//! heads and body chunks, and gets back decisions and cached bytes.
//!
//! Thread model: a [`Cache`] belongs to one thread (it is `!Send`). Thread-per-core
//! means every worker owns its own cache, so no lock is ever taken on the hot path.
//! See `docs/learn/19-cache.md` for the reasoning.
//!
//! Behind the memory there may be a [`disk`], one for all threads. It has threads of its own for
//! what may take long, and the event loops only leave work to them.

#![forbid(unsafe_code)]
#![deny(clippy::print_stdout, clippy::print_stderr)]

mod cache;
mod config;
mod date;
pub mod disk;
mod dump;
mod flight;
mod forgotten;
mod found;
mod headers;
mod key;
mod old;
mod policy;
mod shown;
mod slice;
mod store;
mod view;
mod writer;

pub use cache::{Cache, Lookup, Stats, Status};
pub use config::{CacheConfig, ConfigError, STATUSES, Stale, Valid};
pub use date::{format_http_date, parse_http_date};
pub use dump::{Dump, DumpEntry, clear_mine, dump_mine, register, requests};
pub use flight::{Alone, Coming, Flights, Got, Heard, Lead, Renewed, Seat, Watch};
pub use forgotten::Forgotten;
pub use found::Found;
pub use key::fingerprint;
pub use old::{Follows, Served, Unfit, Use};
pub use shown::{Life, Validators};
pub use slice::{Bytes, Piece, PieceLook, Place, Whole};
pub use view::{CachedResponse, Header, RequestView, ResponseView};
pub use writer::{Refused, StoreTicket, Writer};
