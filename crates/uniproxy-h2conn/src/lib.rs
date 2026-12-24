//! HTTP/2 connection state machine (RFC 9113) for both sides, sans-IO.
//!
//! [`Connection::server`] serves requests, [`Connection::client`] makes them with
//! [`Connection::open`]. Everything else is common to the two: frames, header blocks, stream
//! states, flow control, shutdown, and the limits on what a peer can cost us.
//!
//! The caller owns the socket. Bytes from the peer go into [`Connection::feed`],
//! decoded heads and body chunks come out of [`Connection::poll_event`], and
//! bytes for the peer are read from [`Connection::pending_output`] and released
//! with [`Connection::consume_output`]. No clock is read inside: every call that
//! needs time takes `now_ms`.
//!
//! Frame and HPACK codecs live in `uniproxy-h2`; this crate adds stream states,
//! flow control, the connection-level rules and the abuse defences. The design
//! notes and the requirement list are in `docs/learn/05-http2.md`.
#![forbid(unsafe_code)]
#![deny(clippy::print_stdout, clippy::print_stderr)]

mod config;
mod conn;
mod error;
mod event;
mod stream;

pub use config::{AbuseLimits, Settings};
pub use conn::Connection;
pub use error::{ConnError, SendError};
pub use event::Event;
pub use uniproxy_h2::Fields;
pub use uniproxy_h2::ErrorCode;
