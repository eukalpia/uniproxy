//! Proxy logic for UniProxy: load balancing, health checks, PROXY protocol, TCP proxying.

#![forbid(unsafe_code)]

pub mod hashing;
pub mod health;
pub mod lb;
pub mod pipe;
pub mod proxy_protocol;
pub mod tcp;
pub mod tcp_rules;
pub mod upstream;
