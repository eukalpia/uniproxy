//! uniproxy-peers: a sans-IO implementation of HAProxy's peers protocol (version 2.1), which
//! synchronises stick tables between processes and nodes.
//!
//! Layers, bottom to top:
//! - [`varint`]: HAProxy's encoded integer.
//! - [`table`]: key types, data types, and table definitions.
//! - [`store`]: an in-memory table with an update log.
//! - [`wire`]: frames and message bodies (define, update, ack, control, error).
//! - [`handshake`]: hello and status lines.
//! - [`session`]: one peer connection as a state machine (`feed`, `poll_output`, `on_tick`).
//! - [`resync`]: the startup plan (teach from the old process, then remote peers).
//! - [`timing`]: protocol timers.
//!
//! Nothing here opens a socket or reads a clock. The host supplies both.

#![forbid(unsafe_code)]
#![deny(clippy::print_stdout, clippy::print_stderr)]
#![warn(missing_docs)]

pub mod error;
pub mod handshake;
pub mod resync;
pub mod session;
pub mod store;
pub mod table;
pub mod timing;
pub mod varint;
pub mod wire;

pub use error::Error;
pub use session::{CloseReason, Event, Role, Session};
pub use store::TableStore;
pub use table::{DataSpec, DataType, KeyType, Scalar, TableDef};
