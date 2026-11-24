//! HTTP/1.1 reverse proxy for UniProxy: client connections, routing, backend pools.

#![forbid(unsafe_code)]

pub mod admin;
mod conn;
#[allow(dead_code)] // used once http-request rules are wired in
mod ctx;
mod h2;
pub mod head;
pub mod io;
mod pool;
mod service;

pub use admin::serve_admin;
pub use conn::{live_connections, serve_http, serve_https};
pub use service::{HttpOptions, HttpService, Worker};
