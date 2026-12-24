//! HTTP/3, for clients: the connections that a QUIC endpoint accepts ([`serve`]), and what goes
//! on on one of them ([`link`]). Its requests are served as those of HTTP/2 are ([`crate::mux`]).

mod alternative;
mod link;
mod serve;
pub mod settings;

pub use serve::serve_http3;
