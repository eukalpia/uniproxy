//! The integration tests of the crate, in one program: every program of its own would take
//! seconds to link. `scripts/check-tests.sh` tells about a file that is missing here.

mod cgi;
mod common;
mod decoder;
mod gateway;
mod params;
mod path;
mod proptests;
mod writer;
