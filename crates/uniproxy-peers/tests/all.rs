//! The integration tests of the crate, in one program: every program of its own would take
//! seconds to link. `scripts/check-tests.sh` tells about a file that is missing here.

mod handshake;
mod identity;
mod malformed;
mod proptests;
mod resync;
mod session;
mod shard_send;
mod store_table;
mod varint;
mod wire;
