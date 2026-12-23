//! HTTP/2, on both sides of the proxy.
//!
//! - [`serve`]: a client's connection (TLS with ALPN `h2`, or cleartext with prior knowledge);
//!   [`request`]: one of its requests; [`extended`]: a request for another protocol (WebSocket).
//! - [`origin`]: the connections to servers, shared by the requests of a thread; [`call`]: one
//!   request on such a connection.
//!
//! Both are the same loop around the sans-IO state machine ([`link`]), and neither is seen by
//! the rest of the proxy: a client's request takes part in an exchange through the same two
//! traits as an HTTP/1 one, and a request to a server is a byte stream that speaks HTTP/1.

mod call;
mod extended;
mod link;
mod origin;
mod request;
mod serve;
pub mod settings;

pub(crate) use call::Call;
pub(crate) use origin::{Opened, Sessions, Timing};
pub(crate) use serve::{is_preface, serve_h2};
