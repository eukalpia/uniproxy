#![allow(dead_code)]

pub mod dns;

use std::sync::Arc;

use uniproxy_core::health::{CheckParams, Checks, run_checks};
use uniproxy_core::lb::Pool;

/// Runs the same check for every server of `pool`.
pub fn check_all(pool: &Arc<Pool>, check: CheckParams) -> impl Future<Output = ()> + use<> {
    run_checks(pool.clone(), Checks::alike(check, pool.servers().len()))
}
