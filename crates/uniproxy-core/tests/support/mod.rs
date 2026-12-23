#![allow(dead_code)]

pub mod dns;

use std::sync::Arc;

use uniproxy_core::health::{CheckParams, Checks, run_checks};
use uniproxy_core::lb::Pool;

/// Runs the same check for every server of `pool`.
pub fn check_all(pool: &Arc<Pool>, check: CheckParams) -> impl Future<Output = ()> + use<> {
    run_checks(pool.clone(), Checks::alike(check, pool.servers().len()))
}

/// The numbers of the servers at these places of `pool`, to avoid them.
pub fn numbers<const N: usize>(pool: &Pool, places: [usize; N]) -> [u64; N] {
    places.map(|at| pool.servers()[at].number())
}
