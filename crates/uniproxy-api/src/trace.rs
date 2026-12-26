//! `trace` and `show trace`: what a source of events reports, as it is set by the statements of HAProxy (`trace.c`).
//! There is one source, `session`: the connections of clients. The lines go to a ring in memory, which
//! `show events buf0` prints.

use std::fmt::Write;

/// Whether a trace reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TraceState {
    #[default]
    Stopped,
    /// For one of the events that start it.
    Waiting,
    Running,
}

impl TraceState {
    fn letter(self) -> char {
        match self {
            TraceState::Stopped => '.',
            TraceState::Waiting => 'w',
            TraceState::Running => 'R',
        }
    }
}

/// What a source is set to. The masks have a bit for each event, in the order of [`TraceSource::events`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceSettings {
    pub state: TraceState,
    pub report: u32,
    pub start: u32,
    pub stop: u32,
    pub pause: u32,
    /// The lines are written down.
    pub has_sink: bool,
    /// Which of [`LEVELS`].
    pub level: usize,
    /// Which of [`TraceSource::locks`]: only what has to do with the first one is reported.
    pub lock: usize,
}

impl Default for TraceSettings {
    fn default() -> TraceSettings {
        TraceSettings { state: TraceState::Stopped, report: u32::MAX, start: 0, stop: 0, pause: 0, has_sink: false, level: 1, lock: 0 }
    }
}

/// A source, as it is now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceSource {
    pub name: &'static str,
    pub about: &'static str,
    /// Names and meanings.
    pub events: &'static [(&'static str, &'static str)],
    /// What it can lock on; the first one is nothing.
    pub locks: &'static [(&'static str, &'static str)],
    /// Lines that found no place.
    pub dropped: u64,
    pub settings: TraceSettings,
}

/// The ring that the lines go to.
pub const TRACE_RING: &str = "buf0";

const LEVELS: [(&str, &str); 6] = [
    ("error", "report errors"),
    ("user", "also information useful to the end user"),
    ("proto", "also protocol-level updates"),
    ("state", "also report internal state changes"),
    ("data", "also report data transfers"),
    ("developer", "also report information useful only to the developer"),
];

/// What a statement has come to. The settings that it has changed before it went wrong hold.
pub type Said = Result<String, String>;

/// `trace [<source> [<statement>]*]`. Changes `source.settings`.
pub fn statement(words: &[&str], source: &mut TraceSource) -> Said {
    let [name, rest @ ..] = words else { return Ok(menu(source)) };
    match *name {
        "0" => {
            source.settings.state = TraceState::Stopped;
            return Ok("All traces now stopped\n".into());
        }
        "all" => {}
        name if name == source.name => {}
        name => return Err(format!("No such trace source '{name}'\n")),
    }
    if rest.is_empty() {
        return Ok(COMMANDS.into());
    }
    let mut rest = rest;
    while let [word, more @ ..] = rest {
        if *name == "all" && !matches!(*word, "follow" | "sink" | "level") {
            return Err(format!("'{word}' not applicable to meta-source 'all'\n"));
        }
        // Without its argument each of them lists what there is, and ends the line.
        if let Some(said) = one(word, more.first().copied().unwrap_or(""), source)? {
            return Ok(said);
        }
        rest = more.get(1..).unwrap_or_default();
    }
    Ok(String::new())
}

fn one(word: &str, arg: &str, source: &mut TraceSource) -> Result<Option<String>, String> {
    let TraceSource { name, events, locks, settings, .. } = source;
    match word {
        "event" | "start" | "stop" | "pause" => {
            let is_off = arg.trim_start_matches('+').starts_with(['-', '!']);
            let event = arg.trim_start_matches(['+', '-', '!']);
            let mask = match word {
                "event" => &mut settings.report,
                "start" => &mut settings.start,
                "stop" => &mut settings.stop,
                _ => &mut settings.pause,
            };
            match event {
                "" => {
                    let mut out = format!("Supported events for source {name} (+=enabled, -=disabled):\n");
                    if word != "event" {
                        out.push_str("  - now          : don't wait for events, immediately change the state\n");
                    }
                    out.push_str("  - none         : disable all event types\n  - any          : enable all event types\n");
                    for (at, (event, about)) in events.iter().enumerate() {
                        let _ = writeln!(out, "  {} {event:<12} : {about}", sign(*mask, at));
                    }
                    return Ok(Some(out));
                }
                "now" if word != "event" => {
                    *mask = 0;
                    settings.state = match word {
                        "start" => TraceState::Running,
                        "stop" => TraceState::Stopped,
                        _ => TraceState::Waiting,
                    };
                    return Ok(None);
                }
                "none" => *mask = 0,
                "any" => *mask = u32::MAX,
                event => {
                    let at = events.iter().position(|(name, _)| *name == event).ok_or_else(|| format!("No such trace event '{event}'\n"))?;
                    if is_off { *mask &= !(1 << at) } else { *mask |= 1 << at }
                }
            }
            if word == "start" && *mask != 0 && settings.state == TraceState::Stopped {
                settings.state = TraceState::Waiting;
            }
        }
        "sink" => match arg {
            "none" => settings.has_sink = false,
            TRACE_RING => settings.has_sink = true,
            "" => {
                let [none, ring] = if settings.has_sink { [' ', '*'] } else { ['*', ' '] };
                return Ok(Some(format!(
                    "Supported sinks for source {name} (*=current):\n  {none} none       : no sink\n  {ring} {TRACE_RING:<10} : in-memory ring buffer (show events {TRACE_RING})\n"
                )));
            }
            other => return Err(format!("No such trace sink '{other}'\n")),
        },
        "level" => return choose(arg, &LEVELS, &mut settings.level, "trace level", &format!("Supported trace levels for source {name}")),
        "lock" => return choose(arg, locks, &mut settings.lock, "lock-on criterion", &format!("Supported lock-on criteria for source {name}")),
        // There is one form of a line.
        "verbosity" => return choose(arg, &[("quiet", "only report basic information with no decoding")], &mut 0, "verbosity level", &format!("Supported trace verbosities for source {name}")),
        "follow" => match arg {
            "none" => {}
            "" => return Ok(Some("Not currently following any other source.\nPlease specify another source to follow, among the following ones:\n [.] none       : follow no other source\n".into())),
            other => return Err(format!("No such trace source '{other}'\n")),
        },
        other => return Err(format!("Unknown trace keyword '{other}'\n")),
    }
    Ok(None)
}

/// Sets `now` to the place of `arg` in `all`, or lists them.
fn choose(arg: &str, all: &[(&str, &str)], now: &mut usize, what: &str, title: &str) -> Result<Option<String>, String> {
    if let Some(at) = all.iter().position(|(name, _)| *name == arg) {
        *now = at;
        return Ok(None);
    }
    let mut out = format!("{title}:\n");
    for (at, (name, about)) in all.iter().enumerate() {
        let _ = writeln!(out, "  {} {name:<10} : {about}", if at == *now { '*' } else { ' ' });
    }
    if arg.is_empty() { Ok(Some(out)) } else { Err(format!("No such {what} '{arg}'. {out}")) }
}

fn sign(mask: u32, at: usize) -> char {
    if mask >> at & 1 == 1 { '+' } else { '-' }
}

const COMMANDS: &str = "Supported commands:
  event     : list/enable/disable source-specific event reporting
  level     : list/set trace reporting level
  lock      : automatic lock on thread/connection/stream/...
  follow    : passively follow another source's locked pointer (e.g. session)
  pause     : pause and automatically restart after a specific event
  sink      : list/set event sinks
  start     : start immediately or after a specific event
  stop      : stop immediately or after a specific event
  verbosity : list/set trace output verbosity
";

fn menu(source: &TraceSource) -> String {
    format!(
        "Supported trace sources and states (.=stopped, w=waiting, R=running) :\n [.] 0          : not a source, will immediately stop all traces\n \
         [.] all        : all sources below, only for 'sink', 'level' and 'follow'\n [{}] {:<10} : {}\n",
        source.settings.state.letter(),
        source.name,
        source.about
    )
}

/// `show trace [<source>]`.
pub fn show(name: Option<&str>, source: &TraceSource) -> Said {
    let TraceSource { settings: s, dropped, .. } = source;
    let sink = if s.has_sink { TRACE_RING } else { "none" };
    match name {
        None => Ok(format!(
            "Supported trace sources and states (.=stopped, w=waiting, R=running) :\n [{}] {:<10} -> {sink} [drp {dropped}]  [{}]\n",
            s.state.letter(),
            source.name,
            source.about
        )),
        Some(name) if name != source.name => Err("No such trace source\n".into()),
        Some(name) => {
            let mut out = format!("Trace status for {name}:\n  - sink: {sink} [{dropped} dropped]\n  - event name   :     report    start    stop    pause\n");
            for (at, (event, _)) in source.events.iter().enumerate() {
                let [report, start, stop, pause] = [s.report, s.start, s.stop, s.pause].map(|mask| sign(mask, at));
                let _ = writeln!(out, "    {event:<12} :        {report}        {start}        {stop}       {pause}");
            }
            Ok(out)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source() -> TraceSource {
        TraceSource {
            name: "session",
            about: "client connections",
            events: &[("sess_new", "one has come"), ("sess_end", "one has gone")],
            locks: &[("nothing", "do not lock on anything"), ("session", "lock on the session that started the trace")],
            dropped: 0,
            settings: TraceSettings::default(),
        }
    }

    fn run(source: &mut TraceSource, line: &str) -> Said {
        statement(&line.split_whitespace().collect::<Vec<_>>(), source)
    }

    #[test]
    fn a_line_has_many_statements() {
        let mut s = source();
        // The one of the manual.
        assert_eq!(run(&mut s, "session sink buf0 level user lock session start sess_new pause -sess_end stop now start now"), Ok(String::new()));
        let want = TraceSettings { state: TraceState::Running, has_sink: true, lock: 1, ..TraceSettings::default() };
        assert_eq!(s.settings, want);
        assert_eq!(run(&mut s, "session event -sess_new pause +sess_end"), Ok(String::new()));
        assert_eq!((s.settings.report & 3, s.settings.pause), (2, 2));
        assert_eq!(run(&mut s, "session event none pause any start none"), Ok(String::new()));
        assert_eq!((s.settings.report, s.settings.pause, s.settings.state), (0, u32::MAX, TraceState::Running));
        assert_eq!(run(&mut s, "0"), Ok("All traces now stopped\n".into()));
        assert_eq!(s.settings.state, TraceState::Stopped);
        // An event to start with makes it wait for that.
        assert_eq!(run(&mut s, "session start sess_new"), Ok(String::new()));
        assert_eq!(s.settings.state, TraceState::Waiting);
        assert_eq!(run(&mut s, "all sink none level error"), Ok(String::new()));
        assert_eq!((s.settings.has_sink, s.settings.level), (false, 0));
    }

    #[test]
    fn what_there_is_can_be_asked_for() {
        let mut s = source();
        for (line, part) in [
            ("", " [.] session    : client connections\n"),
            ("session", "\n  sink      : list/set event sinks\n"),
            ("session event", "\n  + sess_new     : one has come\n"),
            ("session start", "\n  - now          : don't wait for events, immediately change the state\n"),
            ("session sink", "\n  * none       : no sink\n    buf0       : "),
            ("session level", "\n  * user       : also information useful to the end user\n"),
            ("session lock", "\n  * nothing    : do not lock on anything\n    session    : lock on"),
            ("session verbosity", "\n  * quiet      : "),
            ("session follow", " [.] none       : "),
        ] {
            let said = run(&mut s, line).unwrap();
            assert!(said.contains(part), "{line}: {said}");
        }
        assert_eq!(s, source(), "asking changes nothing");
    }

    #[test]
    fn what_is_wrong_is_told_in_the_words_of_haproxy() {
        for (line, says) in [
            ("h2", "No such trace source 'h2'\n"),
            ("session event moon", "No such trace event 'moon'\n"),
            ("session event now", "No such trace event 'now'\n"),
            ("session sink stdout", "No such trace sink 'stdout'\n"),
            ("session colour red", "Unknown trace keyword 'colour'\n"),
            ("all event any", "'event' not applicable to meta-source 'all'\n"),
        ] {
            assert_eq!(run(&mut source(), line), Err(says.into()), "{line}");
        }
        let said = run(&mut source(), "session level loud").unwrap_err();
        assert!(said.starts_with("No such trace level 'loud'. Supported trace levels for source session:\n    error      : report errors\n  * user "), "{said}");
    }

    #[test]
    fn the_state_is_shown_as_by_haproxy() {
        let mut s = source();
        run(&mut s, "session sink buf0 start sess_new stop sess_end").unwrap();
        s.dropped = 3;
        assert_eq!(show(None, &s).unwrap().lines().last(), Some(" [w] session    -> buf0 [drp 3]  [client connections]"));
        assert_eq!(
            show(Some("session"), &s).unwrap(),
            "Trace status for session:\n  - sink: buf0 [3 dropped]\n  - event name   :     report    start    stop    pause\n    \
             sess_new     :        +        +        -       -\n    sess_end     :        +        -        +       -\n"
        );
        assert_eq!(show(Some("h2"), &s), Err("No such trace source\n".into()));
    }
}
