//! The integration tests of the crate, in one program: every program of its own would take
//! seconds to link. `scripts/check-tests.sh` tells about a file that is missing here.

mod algo_policy;
mod bench;
mod common;
mod decoder;
mod headers;
mod negotiate;
mod offload;
mod opening;
mod refusals;
mod roundtrip;
mod streaming;
