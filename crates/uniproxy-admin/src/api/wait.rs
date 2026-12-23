//! `wait`: the driver that waits between checks, and the checks of the conditions. The texts
//! are HAProxy's (`cli_io_handler_wait`, `srv_check_for_deletion`).

use std::time::{Duration, Instant};

use uniproxy_api::{Backend, WaitCondition};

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
            if !api.backend_names().contains(&r.backend) {
                return Err("No such backend.".into());
            }
            let state = api
                .servers()
                .into_iter()
                .find(|s| s.be_name == r.backend && s.srv_name == r.server)
                .ok_or("No such server.")?;
            // Maintenance: forced (0x01) or from the configuration (0x04).
            if state.srv_admin_state & 0x05 == 0 {
                return Err("Only servers in maintenance mode can be deleted.".into());
            }
            let busy = api
                .server_conns()
                .rows
                .iter()
                .any(|c| c.be_name == r.backend && c.srv_name == r.server && c.used > 0);
            Ok(!busy)
        }
        WaitCondition::SrvUnknown(r) => {
            let exists = api.servers().iter().any(|s| s.be_name == r.backend && s.srv_name == r.server);
            if exists {
                Err("Server not scheduled for purge.".into())
            } else {
                Ok(true)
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
