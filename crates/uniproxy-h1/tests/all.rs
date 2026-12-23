//! The integration tests of the crate, in one program: every program of its own would take
//! seconds to link. `scripts/check-tests.sh` tells about a file that is missing here.

mod bench;
mod bench_parse;
mod body;
mod chunked;
mod common;
mod cve_regressions;
mod headers;
mod proptests;
mod request;
mod response;
mod review;
