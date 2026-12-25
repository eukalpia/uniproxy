//! The integration tests of the crate, in one program: every program of its own would take
//! seconds to link. `scripts/check-tests.sh` tells about a file that is missing here.

mod bench;
mod delivery;
mod failure;
mod file_open;
mod format;
mod injection;
mod json;
mod syslog;
