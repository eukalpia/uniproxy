//! QUIC (RFC 9000, 9001, 9002) on the threads of [`uniproxy_rt`], as HTTP/3 needs it.
//!
//! The protocol itself is `quinn-proto`, a state machine without sockets and clocks. This crate
//! gives it both: a [`Listener`] has a UDP socket for every thread, an [`Endpoint`] is the part of
//! one thread, and a [`Connection`] stays on the thread that accepted it. A [`Dialer`] opens
//! connections to servers.
//!
//! - Datagrams of a connection that arrive on another thread, because the address of the client
//!   has changed, are passed to the right one (`cid`).
//! - So are those that arrive after a reload, for a connection of the process before (`generation`).
//! - A client that has not shown yet that its address is its own gets no more than three times
//!   the bytes it has sent (RFC 9000, section 8.1), and none of our memory beyond the number of
//!   handshakes that may be under way; above a limit it has to show the address first
//!   ([`Settings::retry_from`]).
//! - What arrives and is not read is bounded by the windows in [`Settings`], and so is what is
//!   sent and not acknowledged.

#![forbid(unsafe_code)]
#![deny(clippy::print_stdout, clippy::print_stderr)]

mod cid;
mod connection;
mod dialer;
mod endpoint;
mod figures;
pub mod generation;
mod link;
mod listener;
mod notify;
mod settings;
mod socket;

pub use bytes::Bytes;
pub use connection::{Connection, Event, Lost, NotWanted, Read};
pub use dialer::{Dialer, Tls};
pub use figures::Figures;
pub use listener::{Attempt, Endpoint, Failed, Listener, Verdict};
pub use settings::{Congestion, Settings};
