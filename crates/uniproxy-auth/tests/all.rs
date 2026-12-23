//! The integration tests of the crate, in one program: every program of its own would take
//! seconds to link. `scripts/check-tests.sh` tells about a file that is missing here.

mod basic_auth;
mod bench;
mod cache;
mod groups;
mod hashes;
mod proptest_check;
mod realm;
