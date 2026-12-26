//! Proxy logic for UniProxy: load balancing, health checks, PROXY protocol, TCP proxying.

#![forbid(unsafe_code)]
#![deny(clippy::print_stdout, clippy::print_stderr)]

pub mod agent;
pub mod agents;
pub mod announce;
pub mod client_ctx;
pub mod cookie;
pub mod cut;
mod errand;
pub mod front_rules;
pub mod gate;
pub mod global_vars;
pub mod greeting;
pub mod hashing;
pub mod health;
pub mod lb;
pub mod live;
pub mod mail;
pub mod meter;
pub mod names;
pub mod newcomer;
pub mod overview;
pub mod pace;
pub mod passive;
pub mod path;
pub mod pipe;
pub mod proxy_protocol;
pub mod sessions;
pub mod sockets;
pub mod stats_page;
pub mod stick;
pub mod stop;
pub mod task_cost;
pub mod tcp;
pub mod tcp_pins;
pub mod tcp_response;
pub mod tcp_rules;
pub mod traces;
mod socks4;
pub mod udp;
pub mod upstream;
pub mod visit;
pub mod way;

pub use errand::ask as ask_threads;
