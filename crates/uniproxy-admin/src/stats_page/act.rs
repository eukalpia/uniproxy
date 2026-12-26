//! What the form of the page does to servers.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use uniproxy_api::{AdminState as Is, HealthState, ServerControl};
use uniproxy_core::lb::{AdminState, Server};
use uniproxy_core::overview::Overview;
use uniproxy_core::stats_page::{Act, Deed, Page, Told};
use uniproxy_rt::note;

use crate::api::{ServerCtl, names};

/// So many servers go into one line of the log.
const NAMES_IN_A_LINE: usize = 32;

pub(super) fn run(proxies: &[Overview], page: &Page, act: &Act) -> Told {
    let backend = proxies.iter().flat_map(|p| &p.backends).find(|b| names(b, &act.backend));
    let Some(backend) = backend.filter(|b| page.shows(&b.name)) else {
        // With a scope it is not told whether there is one of that name.
        return if page.scope.is_empty() { Told::Wrong } else { Told::Denied };
    };
    let servers = backend.pool.servers();
    let by_name: HashMap<&str, &Arc<Server>> = servers.iter().map(|s| (s.name(), s)).collect();
    let (mut asked, mut seen) = (0, HashSet::new());
    let mut changed = Vec::new();
    for name in act.servers.iter().filter(|name| seen.insert(name.as_str())) {
        let Some(server) = by_name.get(name.as_str()) else {
            asked += 1;
            continue;
        };
        if change(server, act.deed) {
            asked += 1;
            changed.push(server.name());
        }
    }
    for some in changed.chunks(NAMES_IN_A_LINE) {
        let (who, word, name) = (act.who.escape_debug(), act.deed.word(), backend.name.escape_debug());
        note!("statistics page: {who}: {word} for {} in {name}", some.join(", ").escape_debug());
    }
    match (asked, changed.len()) {
        (0, _) => Told::Nothing,
        (_, 0) => Told::Wrong,
        (all, done) if all == done => Told::Done,
        _ => Told::Partly,
    }
}

/// `false`: the server is so already, or the deed is not for it. (HAProxy counts neither.)
fn change(server: &Arc<Server>, deed: Deed) -> bool {
    let is = server.admin_state();
    let mut ctl = ServerCtl(server.clone());
    let done = match deed {
        Deed::Ready => ctl.set_admin_state(Is::Ready),
        Deed::Drain => ctl.set_admin_state(Is::Drain),
        Deed::Maint => ctl.set_admin_state(Is::Maint),
        Deed::Disable if is != AdminState::Maint => ctl.set_admin_state(Is::Maint),
        Deed::Enable if is == AdminState::Maint => ctl.set_admin_state(Is::Ready),
        Deed::Stop if is != AdminState::Drain => ctl.set_admin_state(Is::Drain),
        Deed::Start if is == AdminState::Drain => ctl.set_admin_state(Is::Ready),
        Deed::ChecksOff if server.check_layer().is_some() => ctl.set_health_check(false),
        Deed::ChecksOn if server.check_layer().is_some() => ctl.set_health_check(true),
        Deed::HealthUp => ctl.set_health(HealthState::Up),
        Deed::HealthStopping => ctl.set_health(HealthState::Stopping),
        Deed::HealthDown => ctl.set_health(HealthState::Down),
        Deed::AgentOff if server.agent_configured() => ctl.set_agent_check(false),
        Deed::AgentOn if server.agent_configured() => ctl.set_agent_check(true),
        Deed::AgentUp => ctl.set_agent(true),
        Deed::AgentDown => ctl.set_agent(false),
        Deed::Shutdown => ctl.shutdown_sessions(),
        Deed::Disable | Deed::Enable | Deed::Stop | Deed::Start | Deed::ChecksOff | Deed::ChecksOn | Deed::AgentOff | Deed::AgentOn => return false,
    };
    done.is_ok()
}
