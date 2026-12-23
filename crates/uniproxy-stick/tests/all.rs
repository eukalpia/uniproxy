//! The integration tests of the crate, in one program: every program of its own would take
//! seconds to link. `scripts/check-tests.sh` tells about a file that is missing here.

mod bench;
mod data_types;
mod freq;
mod freq_parity;
mod gpc_ops;
mod keys;
mod limiter;
mod schema;
mod stick_data;
mod stick_proptest;
mod stick_table;
mod table;
