//! The integration tests of the crate, in one program: every program of its own would take
//! seconds to link. `scripts/check-tests.sh` tells about a file that is missing here.

mod child;
mod datagrams;
mod driver;
mod emfile;
mod file;
mod link;
#[cfg(target_os = "linux")]
mod netns_root;
mod own_dir;
mod privs;
mod privs_root;
mod program;
mod sock;
#[cfg(target_os = "linux")]
mod vrrp_root;
