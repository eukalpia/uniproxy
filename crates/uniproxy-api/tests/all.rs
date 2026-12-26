//! The integration tests of the crate, in one program: every program of its own would take
//! seconds to link. `scripts/check-tests.sh` tells about a file that is missing here.

mod acme;
mod env;
mod events;
mod exec;
mod maps;
mod no_panic;
mod parse;
mod quic;
mod render;
mod show_stat;
mod state_file;
mod roster;
mod table;
mod vrrp;
