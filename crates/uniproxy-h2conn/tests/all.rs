//! The integration tests of the crate, in one program: every program of its own would take
//! seconds to link. `scripts/check-tests.sh` tells about a file that is missing here.

mod abuse;
mod bench_get;
mod client;
mod flow;
mod handshake;
mod hpack_table;
mod proptest_bytes;
mod requests;
mod streams;
mod total_streams;
mod support;
