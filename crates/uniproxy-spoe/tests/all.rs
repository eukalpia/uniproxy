//! The integration tests of the crate, in one program: every program of its own would take
//! seconds to link. `scripts/check-tests.sh` tells about a file that is missing here.

mod actions;
mod common;
mod data;
mod fake_agent;
mod frames;
mod hello;
mod limits;
mod malformed;
mod proptests;
mod session;
mod varint;
