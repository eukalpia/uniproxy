//! `wait`: the driver that waits between checks, and the checks of the conditions. The texts
//! are HAProxy's (`cli_io_handler_wait`, `srv_check_for_deletion`).

use std::time::{Duration, Instant};

use uniproxy_api::{Backend, WaitCondition};
use uniproxy_core::lb::Stays;

use super::Api;

/// Time between two checks of a condition.
const POLL: Duration = Duration::from_millis(50);

/// Waits for `condition` for at most `delay`. Without one, it is a sleep.
pub(super) async fn run(api: &mut Api<'_>, delay: Duration, condition: Option<&WaitCondition>) -> String {
    let until = Instant::now() + delay;
    loop {
        if let Some(c) = condition {
            match api.wait_check(c) {
                Ok(true) => return "Done.\n".into(),
                Err(why) => return format!("Failed. {why}\n"),
                Ok(false) => {}
            }
        }
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return match condition {
                None => "Done.\n".into(),
                Some(_) => "Wait delay expired.\n".into(),
            };
        }
        uniproxy_rt::sleep(left.min(POLL)).await;
    }
}

/// Whether a condition holds now. The `Err` names why it never will.
pub(super) fn check(api: &Api<'_>, condition: &WaitCondition) -> Result<bool, String> {
    match condition {
        WaitCondition::SrvRemovable(r) => {
            let backend = api.backends().find(|b| b.name == r.backend).ok_or("No such backend.")?;
            let server = backend.pool.server_named(&r.server).ok_or("No such server.")?;
            match server.may_go() {
                Ok(()) => Ok(true),
                Err(Stays::InUse) => Ok(false),
                Err(why) => Err(why.to_string()),
            }
        }
        WaitCondition::SrvUnknown(r) => {
            let backend = api.backends().find(|b| b.name == r.backend);
            match backend.and_then(|b| b.pool.server_named(&r.server)) {
                Some(server) if server.is_leaving() => Ok(false),
                Some(_) => Err("Server not scheduled for purge.".into()),
                None => Ok(true),
            }
        }
        WaitCondition::BeRemovable(name) => {
            if api.backend_names().iter().any(|b| b == name) {
                // Backends are not removed at runtime, so this never becomes true.
                Err("This backend cannot be removed at runtime.".into())
            } else {
                Err("No such backend.".into())
            }
        }
        WaitCondition::BeUnknown(name) => {
            if api.backend_names().iter().any(|b| b == name) {
                Err("Backend not scheduled for purge.".into())
            } else {
                Ok(true)
            }
        }
    }
}
