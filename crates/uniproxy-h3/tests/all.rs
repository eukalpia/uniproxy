//! The integration tests of the crate, in one program: every program of its own would take
//! seconds to link. `scripts/check-tests.sh` tells about a file that is missing here.

mod abuse;
mod control;
mod glitches;
mod ends;
mod frames;
mod proptest_bytes;
mod proptest_exchange;
mod requests;
mod support;
