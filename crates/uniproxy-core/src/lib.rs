//! Proxy logic for UniProxy: load balancing, health checks, PROXY protocol, TCP proxying.

#![forbid(unsafe_code)]

pub mod lb;
pub mod proxy_protocol;
