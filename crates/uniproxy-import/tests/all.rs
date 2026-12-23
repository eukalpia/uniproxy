//! The integration tests of the crate, in one program: every program of its own would take
//! seconds to link. `scripts/check-tests.sh` tells about a file that is missing here.

mod cert_sources;
mod cli;
mod common;
mod compress_cache;
mod defaults;
mod directives;
mod errorpages;
mod errors;
mod golden;
mod hash;
mod health_more;
mod health_wire;
mod invariants;
mod listen;
mod logging;
mod persistence;
mod resolvers;
mod roundtrip;
mod routing;
mod stick;
mod store_acme;
mod rules;
mod site_opts;
mod tcp;
mod tcp_rules;
mod userlist;
