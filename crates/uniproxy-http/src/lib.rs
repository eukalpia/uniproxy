//! The HTTP reverse proxy: clients over HTTP/1.1, HTTP/2 and HTTP/3, servers over HTTP/1.1, HTTP/2,
//! FastCGI, uwsgi and SCGI.
//!
//! A request's way through the crate:
//!
//! 1. [`serve`](serve_http) accepts a connection; `h1`, `h2` or `h3` reads
//!    requests from it.
//! 2. `decide` looks at one request, without I/O: answer it here (`reply`), or a plan for a
//!    server.
//! 3. `exchange` carries the plan out: picks a server, sends, retries, passes the response on.
//!    It is the same code for all protocols, which implement its traits `Intake` and `Outlet`.
//! 4. `access_log` writes down what happened.

#![forbid(unsafe_code)]
#![deny(clippy::print_stdout, clippy::print_stderr)]

mod access_log;
mod authpool;
mod bad_message;
mod body_most;
mod client_conn;
mod ctx;
mod decide;
mod early;
pub mod errors;
mod exchange;
mod fields;
pub mod failure_log;
mod fastcgi;
mod files;
mod forward_auth;
mod front;
mod frontend;
mod h1;
mod h2;
mod h3;
pub mod head;
pub mod io;
pub mod log_line;
mod mirror;
mod mux;
mod persist;
mod place;
mod policies;
mod pool;
mod replace;
mod reply;
mod serve;
mod server_conn;
mod service;
mod signed;
mod ssi;
pub mod site_opts;
#[cfg(test)]
mod state_sizes;
pub mod stats_page;
mod stick;
mod timeline;
mod trace;
mod txn;
mod websocket;

pub use frontend::FrontId;
pub use h3::serve_http3;
pub use h3::settings::{Http3, transport as http3_transport};
pub use serve::{Entrance, TlsConfigs, serve_http, serve_http_with, serve_https, serve_https_with, serve_more, take_over};
pub use service::{HttpOptions, HttpService, Worker};
pub use stick::{Tables as StickTables, build_tables as build_stick_tables};
