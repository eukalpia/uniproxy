//! What happens to the connections of clients, while it happens: the source of `trace` in the runtime API. It is off
//! until somebody turns it on, and then asks each event for no more than one look at a flag.
//!
//! While it is on, an event becomes a line in a ring in memory ([`RING`] bytes at most, the oldest lines go), for
//! `show events buf0`. A lock is held for that long: this is for looking into a problem, and not for keeping on.

use std::collections::VecDeque;
use std::fmt::Write;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use uniproxy_addr::Addr;

/// An event, by its bit in the masks of [`Settings`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Event {
    New = 0,
    Request = 1,
    Server = 2,
    Kill = 3,
    End = 4,
}

/// Their names, by their bits, and what they are. (The first and the last are called as in HAProxy.)
pub const EVENTS: [(&str, &str); 5] = [
    ("sess_new", "a client has connected"),
    ("sess_request", "a request has come on the connection"),
    ("sess_server", "a server is asked for the client"),
    ("sess_kill", "the operator ends the connection"),
    ("sess_end", "the connection is over"),
];

/// What a trace can be limited to, by the number in [`Settings::lock`]: whatever the first event has to do with.
pub const LOCKS: [(&str, &str); 4] = [
    ("nothing", "do not lock on anything"),
    ("session", "lock on the session that started the trace"),
    ("frontend", "lock on the frontend that started the trace"),
    ("thread", "lock on the thread that started the trace"),
];

/// Bytes of the ring, with [`COST`] for each line.
const RING: usize = 1 << 20;
const COST: usize = 48;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum State {
    #[default]
    Stopped,
    /// For one of the events of `start`.
    Waiting,
    Running,
}

/// How the trace is set. The masks have the bits of [`EVENTS`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    pub state: State,
    pub report: u32,
    pub start: u32,
    pub stop: u32,
    pub pause: u32,
    /// The lines are kept.
    pub has_sink: bool,
    /// All that is reported here is of level 1, for the user.
    pub level: usize,
    pub lock: usize,
}

struct Live {
    settings: Settings,
    /// What the trace is limited to now: a number or a name.
    locked: Option<(u64, Box<str>)>,
    lines: VecDeque<Arc<[u8]>>,
    bytes: usize,
    /// The number of the first line that is still there.
    first: u64,
}

static IS_ON: AtomicBool = AtomicBool::new(false);
static LIVE: Mutex<Live> = Mutex::new(Live {
    settings: Settings { state: State::Stopped, report: u32::MAX, start: 0, stop: 0, pause: 0, has_sink: false, level: 1, lock: 0 },
    locked: None,
    lines: VecDeque::new(),
    bytes: 0,
    first: 0,
});

fn live() -> MutexGuard<'static, Live> {
    LIVE.lock().unwrap_or_else(PoisonError::into_inner)
}

pub fn settings() -> Settings {
    live().settings.clone()
}

/// Takes effect at once. What the trace was limited to is let go.
pub fn set(settings: Settings) {
    let mut live = live();
    if (live.settings.lock, live.settings.state) != (settings.lock, settings.state) {
        live.locked = None;
    }
    IS_ON.store(settings.state != State::Stopped, Relaxed);
    live.settings = settings;
}

/// Reads the lines from the oldest one on, or with `is_new` those that come from now on. Gives some at a time.
pub fn follow(is_new: bool) -> impl FnMut() -> Vec<Vec<u8>> {
    const AT_ONCE: usize = 1000;
    let mut next = if is_new { live().end() } else { 0 };
    move || {
        let some: Vec<Arc<[u8]>> = {
            let live = live();
            next = next.max(live.first);
            live.lines.iter().skip((next - live.first) as usize).take(AT_ONCE).cloned().collect()
        };
        next += some.len() as u64;
        some.iter().map(|line| line.to_vec()).collect()
    }
}

/// The connection that an event is of.
pub(crate) struct Seen<'a> {
    pub id: u64,
    pub client: Addr,
    pub frontend: &'a str,
    /// The server that is asked.
    pub server: Option<&'a str>,
    pub requests: u32,
    pub age: Duration,
}

/// Something has happened to a connection. `of` is not asked while nobody wants to know.
#[inline]
pub(crate) fn happens<'a>(event: Event, of: impl FnOnce() -> Seen<'a>) {
    if IS_ON.load(Relaxed) {
        live().sees(event, &of());
    }
}

impl Live {
    fn end(&self) -> u64 {
        self.first + self.lines.len() as u64
    }

    /// As `__trace_enabled` and `__trace` of HAProxy.
    fn sees(&mut self, event: Event, seen: &Seen<'_>) {
        let s = &mut self.settings;
        let bit = 1 << event as u32;
        if s.state == State::Stopped || (s.report | s.start | s.stop | s.pause) & bit == 0 {
            return;
        }
        if s.state == State::Waiting {
            if s.start & bit == 0 {
                return;
            }
            s.state = State::Running;
        }
        // (The upper bits of an id are the thread.)
        let of = match s.lock {
            1 => Some((seen.id, "")),
            2 => Some((0, seen.frontend)),
            3 => Some((seen.id >> 48, "")),
            _ => None,
        };
        match (&self.locked, of) {
            (Some((number, name)), of) if of != Some((*number, name)) => return,
            (None, Some((number, name))) => self.locked = Some((number, name.into())),
            _ => {}
        }
        let (stop, pause) = (s.stop & bit != 0, s.pause & bit != 0);
        if s.report & bit != 0 && s.level >= 1 && s.has_sink {
            let line = line(event, seen);
            self.keep(line);
        }
        if stop {
            (self.settings.state, self.locked) = (State::Stopped, None);
            IS_ON.store(false, Relaxed);
        } else if pause {
            (self.settings.state, self.locked) = (State::Waiting, None);
        }
    }

    fn keep(&mut self, line: String) {
        self.bytes += line.len() + COST;
        self.lines.push_back(line.into_bytes().into());
        while self.bytes > RING
            && let Some(old) = self.lines.pop_front()
        {
            self.bytes -= old.len() + COST;
            self.first += 1;
        }
    }
}

/// `<seconds> [<thread>|session|1|<event>] id=0x1000000000001 src=10.0.0.1:5000 fe=web ...`
fn line(event: Event, seen: &Seen<'_>) -> String {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    let mut line = format!(
        "{}.{:06} [{:02}|session|1|{}] id={:#x} src={} fe={}",
        now.as_secs(),
        now.subsec_micros(),
        seen.id >> 48,
        EVENTS[event as usize].0,
        seen.id,
        seen.client,
        seen.frontend
    );
    if let Some(server) = seen.server {
        let _ = write!(line, " srv={server}");
    }
    if event != Event::New {
        let _ = write!(line, " requests={} age={:?}", seen.requests, Duration::from_millis(seen.age.as_millis() as u64));
    }
    line
}

#[cfg(test)]
mod tests {
    use super::*;

    fn live_with(change: impl FnOnce(&mut Settings)) -> Live {
        let mut settings = Settings { state: State::Running, report: u32::MAX, start: 0, stop: 0, pause: 0, has_sink: true, level: 1, lock: 0 };
        change(&mut settings);
        Live { settings, locked: None, lines: VecDeque::new(), bytes: 0, first: 0 }
    }

    fn seen(id: u64) -> Seen<'static> {
        Seen { id, client: "10.0.0.1:5000".parse().unwrap(), frontend: "web", server: None, requests: 2, age: Duration::from_millis(1500) }
    }

    /// The id and the event of each line.
    fn lines(live: &Live) -> Vec<String> {
        let short = |line: &Arc<[u8]>| {
            let line = String::from_utf8(line.to_vec()).unwrap();
            let (_, rest) = line.split_once("|session|1|").unwrap();
            rest.split(' ').take(2).collect::<Vec<_>>().join(" ")
        };
        live.lines.iter().map(short).collect()
    }

    #[test]
    fn a_line_says_what_has_happened_to_whom() {
        let of_server = Seen { server: Some("s1"), ..seen(0x2_0000_0000_0007) };
        let text = line(Event::Server, &of_server);
        assert!(text.ends_with(" [02|session|1|sess_server] id=0x2000000000007 src=10.0.0.1:5000 fe=web srv=s1 requests=2 age=1.5s"), "{text}");
        assert!(line(Event::New, &seen(1)).ends_with("sess_new] id=0x1 src=10.0.0.1:5000 fe=web"));
    }

    #[test]
    fn only_what_is_asked_for_is_reported() {
        let mut live = live_with(|s| s.report = 1 << Event::End as u32);
        [Event::New, Event::Request, Event::End].into_iter().for_each(|e| live.sees(e, &seen(1)));
        assert_eq!(lines(&live), ["sess_end] id=0x1"]);
        for nothing in [live_with(|s| s.has_sink = false), live_with(|s| s.level = 0), live_with(|s| s.state = State::Stopped)] {
            let mut live = nothing;
            live.sees(Event::New, &seen(1));
            assert!(live.lines.is_empty());
        }
    }

    /// `lock session start sess_new pause sess_end`: whole connections, one after the other.
    #[test]
    fn a_locked_trace_follows_one_connection_to_its_end() {
        let mut live = live_with(|s| (s.state, s.lock, s.start, s.pause) = (State::Waiting, 1, 1, 1 << Event::End as u32));
        for (event, id) in [(Event::Request, 9), (Event::New, 1), (Event::New, 2), (Event::Request, 2), (Event::Request, 1), (Event::End, 2), (Event::End, 1), (Event::Request, 2), (Event::New, 3)] {
            live.sees(event, &seen(id));
        }
        assert_eq!(lines(&live), ["sess_new] id=0x1", "sess_request] id=0x1", "sess_end] id=0x1", "sess_new] id=0x3"]);
        live.settings.stop = 1 << Event::Kill as u32;
        live.sees(Event::Kill, &seen(3));
        live.sees(Event::End, &seen(3));
        assert_eq!((live.settings.state, lines(&live).len()), (State::Stopped, 5));
    }

    #[test]
    fn the_ring_has_a_bound() {
        let mut live = live_with(|_| {});
        (0..20_000).for_each(|id| live.sees(Event::New, &seen(id)));
        assert!(live.bytes <= RING && live.lines.len() > 5_000, "{} {}", live.bytes, live.lines.len());
        assert_eq!(live.end(), 20_000);
        assert_eq!(live.bytes, live.lines.iter().map(|l| l.len() + COST).sum::<usize>());
    }
}
