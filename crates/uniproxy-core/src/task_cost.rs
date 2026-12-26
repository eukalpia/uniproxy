//! What the work on a request has cost, as the rules and the log read it (`cpu_*`, `lat_*`).

use uniproxy_acl::fact::Cost;
use uniproxy_acl::sample::Sample;
use uniproxy_rt::task_cost;

/// One value of the task that works on it now. `None` when tasks are not measured.
pub fn sample(which: Cost) -> Option<Sample<'static>> {
    let cost = task_cost()?;
    let calls = u128::from(cost.calls.max(1));
    let value = match which {
        Cost::Calls => u128::from(cost.calls),
        Cost::Ran => cost.ran.as_nanos(),
        Cost::RanPerCall => cost.ran.as_nanos() / calls,
        Cost::Waited => cost.waited.as_nanos(),
        Cost::WaitedPerCall => cost.waited.as_nanos() / calls,
    };
    Some(Sample::Int(i64::try_from(value).unwrap_or(i64::MAX)))
}
