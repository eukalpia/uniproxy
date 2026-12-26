//! The integration tests of the crate, in one program: every program of its own would take
//! seconds to link. `scripts/check-tests.sh` tells about a file that is missing here.

mod early;
mod late;
mod generations;
mod limits;
mod relay;
mod streams;
mod support;
mod threads;
mod waiting;
