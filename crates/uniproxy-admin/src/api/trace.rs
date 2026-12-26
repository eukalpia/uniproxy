//! `trace`: the connections of clients, from [`uniproxy_core::live`].

use uniproxy_api::{TraceSettings, TraceSource, TraceState};
use uniproxy_core::live::{self, Settings, State};

pub(super) fn source() -> TraceSource {
    let Settings { state, report, start, stop, pause, has_sink, level, lock } = live::settings();
    let state = match state {
        State::Stopped => TraceState::Stopped,
        State::Waiting => TraceState::Waiting,
        State::Running => TraceState::Running,
    };
    TraceSource {
        name: "session",
        about: "client connections",
        events: &live::EVENTS,
        locks: &live::LOCKS,
        dropped: 0,
        settings: TraceSettings { state, report, start, stop, pause, has_sink, level, lock },
    }
}

pub(super) fn set(settings: TraceSettings) {
    let TraceSettings { state, report, start, stop, pause, has_sink, level, lock } = settings;
    let state = match state {
        TraceState::Stopped => State::Stopped,
        TraceState::Waiting => State::Waiting,
        TraceState::Running => State::Running,
    };
    live::set(Settings { state, report, start, stop, pause, has_sink, level, lock });
}
