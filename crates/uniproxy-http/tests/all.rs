//! The integration tests of the crate, in one program: every program of its own would take
//! seconds to link. `scripts/check-tests.sh` tells about a file that is missing here.

mod after_response;
mod api_more;
mod auth;
mod backend_tls;
mod backend_verify_host;
mod balance_keys;
mod cache;
mod captures;
mod compress;
mod cookie;
mod cookie_modes;
mod difftest_regressions;
mod duplex;
mod error_pages;
mod errors;
mod h2;
mod h2_backend;
mod head_end;
mod hostile;
mod http_options;
mod https;
mod item4_runtime;
mod lists;
mod mtls;
mod options_more;
mod pins;
mod proxy;
mod retry;
mod rules;
mod stick_fetches;
mod support;
mod timing_rules;
mod ui;
mod variables;
