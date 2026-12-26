//! `show events`: the rings of the log and the lines they hold, and the one of `trace`.

use uniproxy_api::{EventRing, MAX_EVENT_LINES, TRACE_RING};
use uniproxy_core::live;

use crate::{Events, Follower};

/// A ring of the configuration may have the name of the one of `trace`. Then that one is shown.
fn is_of_trace(events: &dyn Events, ring: &str) -> bool {
    ring == TRACE_RING && !events.rings().iter().any(|(name, ..)| name == ring)
}

pub(super) fn rings(events: &dyn Events) -> Vec<EventRing> {
    let of_trace = is_of_trace(events, TRACE_RING).then(|| EventRing { name: TRACE_RING.into(), description: "in-memory ring buffer of 'trace'".into(), dropped: 0 });
    let of_log = events.rings().into_iter().map(|(name, description, dropped)| EventRing { name, description, dropped });
    of_trace.into_iter().chain(of_log).collect()
}

pub(super) fn lines(events: &dyn Events, ring: &str) -> Option<Vec<Vec<u8>>> {
    if !is_of_trace(events, ring) {
        return events.lines(ring);
    }
    let mut next = live::follow(false);
    let mut all = Vec::new();
    // (The ring holds less than the bound.)
    while all.len() < MAX_EVENT_LINES {
        let some = next();
        if some.is_empty() {
            break;
        }
        all.extend(some);
    }
    Some(all)
}

pub(crate) fn follow(events: &dyn Events, ring: &str, is_new: bool) -> Option<Follower> {
    if is_of_trace(events, ring) { Some(Box::new(live::follow(is_new))) } else { events.follow(ring, is_new) }
}
