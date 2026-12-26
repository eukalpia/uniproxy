//! How `show stat` says that a server does: the `status` in the words of `stats-proxy.c`, and what its last check has
//! found in those of `check.c`.

use std::sync::Arc;

use uniproxy_core::lb::{AdminState, Server};

/// The names of `HCHK_STATUS_*`, by their numbers. (Those without a name are no results.)
const CHECKS: [(&str, &str); 21] = [
    ("UNK", "Unknown"),
    ("INI", "Initializing"),
    ("", ""),
    ("CHECKED", "No status change"),
    ("HANA", "Health analyze"),
    ("SOCKERR", "Socket error"),
    ("L4OK", "Layer4 check passed"),
    ("L4TOUT", "Layer4 timeout"),
    ("L4CON", "Layer4 connection problem"),
    ("L6OK", "Layer6 check passed"),
    ("L6TOUT", "Layer6 timeout"),
    ("L6RSP", "Layer6 invalid response"),
    ("L7TOUT", "Layer7 timeout"),
    ("L7RSP", "Layer7 invalid response"),
    ("", ""),
    ("L7OK", "Layer7 check passed"),
    ("L7OKC", "Layer7 check conditionally passed"),
    ("L7STS", "Layer7 wrong status"),
    ("PROCERR", "External check error"),
    ("PROCTOUT", "External check timeout"),
    ("PROCOK", "External check passed"),
];

/// What the checks of a server say.
pub(super) struct Check {
    pub word: &'static str,
    pub about: &'static str,
    pub rise: u32,
    pub fall: u32,
    pub health: u32,
}

/// `None`: nothing checks it, or not now.
pub(super) fn check(server: &Server) -> Option<Check> {
    server.check_layer().filter(|_| server.health_switched_on() && server.admin_state() != AdminState::Maint)?;
    // Until the first one has ended it is as HAProxy begins.
    let status = server.check_status().max(1);
    let (word, about) = CHECKS.get(usize::from(status)).copied().filter(|(word, _)| !word.is_empty()).unwrap_or(CHECKS[0]);
    let (rise, fall) = server.check_thresholds().unwrap_or((1, 1));
    Some(Check { word, about, rise, fall, health: server.check_health() })
}

/// What `stats_fill_sv_line` looks at.
#[derive(Clone, Copy)]
struct Facts<'a> {
    admin: AdminState,
    /// `proxy/server` that a maintenance is inherited from.
    via: Option<&'a str>,
    /// It is called by a name that has no address.
    is_lost: bool,
    up: bool,
    stopping: bool,
    /// Rise, fall and the counter of the check that decides, if one does.
    check: Option<(u32, u32, u32)>,
    /// An agent has a say, and whether it says that the server is down.
    agent: Option<bool>,
}

/// `via`: the server that it follows, if it is one.
pub(super) fn of(server: &Arc<Server>, via: Option<&str>) -> String {
    // The checks are those of the server at the end of the chain.
    let mut checked = server.clone();
    while let Some(next) = checked.tracked_server() {
        checked = next;
    }
    let has_check = checked.check_layer().is_some() && checked.health_switched_on();
    word(Facts {
        admin: server.admin_state(),
        via: via.filter(|_| server.inherits_maint()),
        is_lost: server.is_name_resolved() && !server.is_placed(),
        up: server.is_up(),
        stopping: server.is_stopping(),
        check: checked.check_thresholds().filter(|_| has_check).map(|(rise, fall)| (rise, fall, checked.check_health())),
        agent: (checked.agent_configured() && checked.agent_enabled()).then(|| checked.agent_says_down()),
    })
}

fn word(f: Facts<'_>) -> String {
    if f.is_lost {
        return "MAINT (resolution)".into();
    }
    if f.admin == AdminState::Maint {
        return f.via.map_or_else(|| "MAINT".into(), |via| format!("MAINT (via {via})"));
    }
    // How far it is on its way to the other state; `None`: it is not.
    let going = f.check.and_then(|(rise, fall, health)| match f.up {
        true if health < rise + fall - 1 => Some(format!(" {}/{fall}", (health + 1).saturating_sub(rise))),
        false if health > 0 => Some(format!(" {health}/{rise}")),
        _ => None,
    });
    let (name, going) = match (f.up, f.stopping, f.admin) {
        (true, true, _) => ("NOLB", going),
        (true, false, AdminState::Drain) if f.agent.is_some() => return "DRAIN (agent)".into(),
        (true, false, AdminState::Drain) => ("DRAIN", going),
        (true, false, _) if f.check.is_none() => return "no check".into(),
        (true, false, _) => ("UP", going),
        (false, ..) if f.agent == Some(true) => return "DOWN (agent)".into(),
        (false, ..) => ("DOWN", going),
    };
    format!("{name}{}", going.unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    const UP: Facts<'_> = Facts { admin: AdminState::Ready, via: None, is_lost: false, up: true, stopping: false, check: Some((2, 3, 4)), agent: None };

    #[test]
    fn the_words_are_those_of_haproxy() {
        let down = Facts { up: false, check: Some((2, 3, 0)), ..UP };
        let (maint, drain) = (Facts { admin: AdminState::Maint, ..UP }, Facts { admin: AdminState::Drain, ..UP });
        for (facts, says) in [
            (UP, "UP"),
            (Facts { check: Some((2, 3, 3)), ..UP }, "UP 2/3"),
            (Facts { check: Some((2, 3, 2)), ..UP }, "UP 1/3"),
            (Facts { check: None, ..UP }, "no check"),
            (Facts { check: None, agent: Some(false), ..UP }, "no check"),
            (down, "DOWN"),
            (Facts { check: Some((2, 3, 1)), ..down }, "DOWN 1/2"),
            (Facts { check: None, ..down }, "DOWN"),
            (Facts { agent: Some(true), ..down }, "DOWN (agent)"),
            (maint, "MAINT"),
            (Facts { up: false, ..maint }, "MAINT"),
            // A maintenance inherited from the tracked server names it.
            (Facts { via: Some("be/b"), ..maint }, "MAINT (via be/b)"),
            (Facts { is_lost: true, ..UP }, "MAINT (resolution)"),
            (drain, "DRAIN"),
            (Facts { check: Some((2, 3, 3)), ..drain }, "DRAIN 2/3"),
            (Facts { agent: Some(false), ..drain }, "DRAIN (agent)"),
            (Facts { check: None, ..drain }, "DRAIN"),
            // A drained server that is down is DOWN.
            (Facts { admin: AdminState::Drain, ..down }, "DOWN"),
            (Facts { stopping: true, ..UP }, "NOLB"),
            (Facts { stopping: true, check: Some((2, 3, 3)), ..UP }, "NOLB 2/3"),
            (Facts { stopping: true, ..drain }, "NOLB"),
            (Facts { stopping: true, ..maint }, "MAINT"),
        ] {
            assert_eq!(word(facts), says);
        }
    }
}
