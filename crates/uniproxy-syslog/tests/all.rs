//! The integration tests of the crate, in one program: every program of its own would take
//! seconds to link. `scripts/check-tests.sh` tells about a file that is missing here.

mod format;
mod forward;
mod framer;
mod message;
mod net;
mod parse;
mod prop;
mod ring;
mod sample;
