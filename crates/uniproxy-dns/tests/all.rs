//! The integration tests of the crate, in one program: every program of its own would take
//! seconds to link. `scripts/check-tests.sh` tells about a file that is missing here.

mod codec;
mod common;
mod ids;
mod txt;
mod zone;
mod names_config;
mod proptests;
mod resolve;
mod srv;
mod strict;
