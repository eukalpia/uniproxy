//! The integration tests of the crate, in one program: every program of its own would take
//! seconds to link. `scripts/check-tests.sh` tells about a file that is missing here.

mod age;
mod cacheability;
mod common;
mod concurrency;
mod disk;
mod disk_faults;
mod disk_head;
mod disk_replaced;
mod disk_shared;
mod disk_stale;
mod dump;
mod conditional;
mod eviction;
mod flight;
mod freshness;
mod model;
mod model_random;
mod oversize;
mod poisoning;
mod proptest_ops;
mod stale;
mod vary;
