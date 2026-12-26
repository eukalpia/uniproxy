//! The integration tests of the crate, in one program: every program of its own would take
//! seconds to link. `scripts/check-tests.sh` tells about a file that is missing here.

mod alpn_challenge;
mod bench;
mod certificates;
mod client_sessions;
mod common;
mod early_data;
mod ignored_errors;
mod keep;
mod keylog;
mod params;
mod sigalgs;
mod tickets;
mod tls;
