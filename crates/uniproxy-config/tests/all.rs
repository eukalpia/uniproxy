//! The integration tests of the crate, in one program: every program of its own would take
//! seconds to link. `scripts/check-tests.sh` tells about a file that is missing here.

mod backend_schemes;
mod balance_variants;
mod cookie_persist;
mod dns;
mod examples;
mod hash;
mod health_keys;
mod health_parse;
mod item4_options;
mod json_schema;
mod listen_options;
mod log_targets;
mod model;
mod retry_on;
mod review;
mod schema;
mod server_options;
mod syntax;
mod tls_params;
mod stick;
mod use_server;
mod values;
