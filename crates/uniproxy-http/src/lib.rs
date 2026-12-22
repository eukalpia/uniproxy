//! HTTP/1.1 reverse proxy for UniProxy: client connections, routing, backend pools.

#![forbid(unsafe_code)]

pub mod admin;
mod conn;
pub mod api;
pub mod errors;
pub mod site_opts;
mod authpool;
mod ctx;
mod h2;
pub mod head;
pub mod io;
mod persist;
mod pool;
mod service;
mod stick;

pub use admin::serve_admin;
pub use conn::{TlsConfigs, live_connections, serve_http, serve_http_with, serve_https, serve_https_with};
pub use service::{HttpOptions, HttpService, Worker};
