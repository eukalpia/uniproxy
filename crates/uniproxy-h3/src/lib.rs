//! HTTP/3 (RFC 9114) with QPACK (RFC 9204), both sides, sans-IO.
//!
//! [`Connection::server`] serves requests, [`Connection::client`] makes them. The machine
//! owns no sockets, no clock and no QUIC: the transport owns the streams. It tells the
//! machine what arrived ([`Connection::recv`], [`Connection::on_reset`],
//! [`Connection::on_stop_sending`], [`Connection::on_connection_closed`]), takes what the
//! machine has found ([`Connection::poll_event`]) and sends what it queues
//! ([`Connection::poll_output`]): bytes per stream, streams to open, resets and stops.
//!
//! Stream numbers are QUIC stream ids (RFC 9000 section 2.1). The machine assigns the ids of the
//! streams it opens itself: request streams of a client are 0, 4, 8, ...; the control and QPACK
//! streams are unidirectional and open in the order control, encoder, decoder. The transport
//! must open them with those ids, which is what QUIC does when they are opened in that order.
//!
//! No dynamic table is used: we advertise a capacity of 0 and never insert, so the QPACK
//! streams carry no state and there is no blocking. See `qpack`.
//!
//! The design notes are in the source of each module; every rule cites its section.
#![forbid(unsafe_code)]
#![deny(clippy::print_stdout, clippy::print_stderr)]

mod config;
mod conn;
mod error;
mod event;
mod frame;
mod qpack;
mod settings;
mod varint;

pub use config::{AbuseLimits, Settings};
pub use conn::Connection;
pub use error::{ConnError, ErrorCode, SendError};
pub use event::{Event, Output};
pub use uniproxy_h2::Fields;
