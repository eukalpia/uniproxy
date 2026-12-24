//! Proxy logic for UniProxy: load balancing, health checks, PROXY protocol, TCP proxying.

#![forbid(unsafe_code)]
#![deny(clippy::print_stdout, clippy::print_stderr)]

pub mod agent;
pub mod announce;
pub mod cookie;
pub mod cut;
mod errand;
pub mod gate;
pub mod greeting;
pub mod hashing;
pub mod health;
pub mod lb;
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
pub mod stop;
pub mod tcp;
pub mod stick;
pub mod tcp_rules;
pub mod upstream;
pub mod visit;
