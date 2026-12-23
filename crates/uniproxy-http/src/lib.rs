//! The HTTP reverse proxy: HTTP/1.1 and HTTP/2 clients, HTTP/1.1 servers.
//!
//! A request's way through the crate:
//!
//! 1. [`serve`](serve_http) accepts a connection; `h1` or `h2` reads requests from it.
//! 2. `decide` looks at one request, without I/O: answer it here (`reply`), or a plan for a
//!    server.
//! 3. `exchange` carries the plan out: picks a server, sends, retries, passes the response on.
//!    It is the same code for both protocols, which implement its `Client` trait.
//! 4. `access_log` writes down what happened.

#![forbid(unsafe_code)]
#![deny(clippy::print_stdout, clippy::print_stderr)]

mod access_log;
mod authpool;
mod bad_message;
mod client_conn;
mod ctx;
mod decide;
pub mod errors;
mod exchange;
mod fields;
pub mod failure_log;
mod log_line;
mod fastcgi;
mod h1;
mod h2;
pub mod head;
pub mod io;
mod persist;
mod place;
mod pool;
mod reply;
mod serve;
mod server_conn;
mod service;
pub mod site_opts;
#[cfg(test)]
mod state_sizes;
mod stick;
mod timeline;
mod txn;
mod websocket;

pub use serve::{TlsConfigs, serve_http, serve_http_with, serve_https, serve_https_with};
pub use service::{HttpOptions, HttpService, Worker};
