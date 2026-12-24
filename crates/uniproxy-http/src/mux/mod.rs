//! Requests of a client's connection that carries many of them at once: HTTP/2 and HTTP/3.
//!
//! A protocol brings a [`Stream`] for each request, and a [`Held`] for the connection. What is
//! here is the same for both: the fields as a request of HTTP/1 ([`request`]), the two sides of
//! the client in an exchange ([`intake`], [`outlet`]), a stream that is the connection of another
//! protocol ([`extended`]), and how long a connection may rest ([`client`]).

mod client;
mod extended;
mod inbox;
mod intake;
mod outlet;
mod request;

pub(crate) use client::{Client, Held, attend};
pub(crate) use inbox::{Inbox, Notify};
pub(crate) use request::Request;

/// Why a stream ends before its time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Cut {
    /// Nobody has worked on the request: the client may send it again.
    Refused,
    /// Its connection of another protocol is over.
    Cancelled,
    /// The response cannot be completed.
    Failed,
    /// The response is complete, and the rest of the request is of no use.
    NotNeeded,
}

/// The stream of one request.
pub(crate) trait Stream: Copy {
    /// What has arrived of the request's body.
    fn inbox(&self) -> &Inbox;

    /// `n` bytes that were taken from the inbox have left our memory: the client may send as many
    /// more.
    fn consumed(&self, n: usize);

    /// Sends a head, or the trailers. The names are in lowercase.
    fn send_fields(&self, fields: &[(&[u8], &[u8])], end: bool) -> Result<(), ()>;

    /// Sends as much of `data` as the client takes now, and says how much; then `writable` of the
    /// inbox tells when it takes more. The rest must be offered next. `None`: the stream is over.
    fn offer(&self, data: &[u8], end: bool) -> Option<usize>;

    /// Ends what is still open of the stream. False if nothing was.
    fn reset(&self, why: Cut) -> bool;
}
