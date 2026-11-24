//! Proxy logic for UniProxy: load balancing, health checks, PROXY protocol, TCP proxying.

#![forbid(unsafe_code)]

pub mod health;
pub mod lb;
pub mod pipe;
pub mod proxy_protocol;
pub mod tcp;
