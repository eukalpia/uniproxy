//! HTTP/1.1 reverse proxy for UniProxy: client connections, routing, backend pools.

#![forbid(unsafe_code)]

pub mod admin;
mod conn;
pub mod head;
pub mod io;
mod pool;
mod service;

pub use admin::serve_admin;
pub use conn::{serve_http, serve_https};
pub use service::{HttpOptions, HttpService, Worker};
