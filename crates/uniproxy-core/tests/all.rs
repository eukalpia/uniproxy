//! The integration tests of the crate, in one program: every program of its own would take
//! seconds to link. `scripts/check-tests.sh` tells about a file that is missing here.

mod announce;
mod cookie;
mod counters;
mod cut;
mod fuzz_regression_v1_ipv6;
mod gate;
mod hashing;
mod health;
mod health_agent;
mod health_checks;
mod health_comments;
mod health_protocols;
mod health_target;
mod lb;
mod lb_hash;
mod meter;
mod names;
mod names_dns;
mod pipe;
mod proxy_accept;
mod proxy_protocol;
mod queue;
mod server_options;
mod support;
mod tcp;
mod upstream;
mod visit;
