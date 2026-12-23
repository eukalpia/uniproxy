//! `show events`: the rings of the log and the lines they hold.

use uniproxy_api::EventRing;

use crate::Events;

pub(super) fn rings(events: &dyn Events) -> Vec<EventRing> {
    events.rings().into_iter().map(|(name, description, dropped)| EventRing { name, description, dropped }).collect()
}
