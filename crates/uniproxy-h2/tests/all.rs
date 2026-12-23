//! The integration tests of the crate, in one program: every program of its own would take
//! seconds to link. `scripts/check-tests.sh` tells about a file that is missing here.

mod bench_hpack;
#[path = "support/rfc7541_appendix_c.rs"]
mod data;
mod hpack_rfc7541;
mod proptest_frame;
mod proptest_hpack;
