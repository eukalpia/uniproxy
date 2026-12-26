//! `wait`: the driver that waits between checks, and the checks of the conditions. The texts
//! are HAProxy's (`cli_io_handler_wait`, `srv_check_for_deletion`).

use std::time::{Duration, Instant};

use uniproxy_api::{Backend, WaitCondition};
use uniproxy_core::lb::Stays;

use super::Api;

/// Time between two checks of a condition.
const POLL: Duration = Duration::from_millis(50);

/// Waits for `condition` for at most `delay`. Without one, it is a sleep.
pub(super) async fn run(api: &Api<'_>, delay: Duration, condition: Option<&WaitCondition>) -> Result<String, String> {
    let until = Instant::now() + delay;
    loop {
        if let Some(c) = condition {
            match api.wait_check(c) {
                Ok(true) => return Ok("Done.".into()),
                Err(why) => return Err(format!("Failed. {why}")),
                Ok(false) => {}
            }
        }
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return match condition {
                None => Ok("Done.".into()),
                Some(_) => Err("Wait delay expired.".into()),
            };
        }
        uniproxy_rt::sleep(left.min(POLL)).await;
    }
}

/// Whether a condition holds now. The `Err` names why it never will.
pub(super) fn check(api: &Api<'_>, condition: &WaitCondition) -> Result<bool, String> {
    match condition {
        WaitCondition::SrvRemovable(r) => {
            let r = api.resolve(r);
            if !api.has_backend(&r.backend) {
                return Err("No such backend.".into());
            }
            let server = api.found(&r.backend, &r.server).ok_or("No such server.")?;
            match server.may_go() {
                Ok(()) => Ok(true),
                Err(Stays::InUse) => Ok(false),
                Err(why) => Err(why.to_string()),
            }
        }
        WaitCondition::SrvUnknown(r) => {
            let r = api.resolve(r);
            match api.found(&r.backend, &r.server) {
                Some(server) if server.is_leaving() => Ok(false),
                Some(_) => Err("Server not scheduled for purge.".into()),
                None => Ok(true),
            }
        }
        WaitCondition::BeRemovable(name) => {
            if api.has_backend(name) {
                // Backends are not removed at runtime, so this never becomes true.
                Err("This backend cannot be removed at runtime.".into())
            } else {
                Err("No such backend.".into())
            }
        }
        WaitCondition::BeUnknown(name) => {
            if api.has_backend(name) {
                Err("Backend not scheduled for purge.".into())
            } else {
                Ok(true)
            }
        }
    }
}
