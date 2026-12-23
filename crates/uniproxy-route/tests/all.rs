//! The integration tests of the crate, in one program: every program of its own would take
//! seconds to link. `scripts/check-tests.sh` tells about a file that is missing here.

mod fuzz;
mod host;
mod path;
mod route;
mod scaling;
mod support;
