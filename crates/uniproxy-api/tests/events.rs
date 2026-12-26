//! `show events`: listing the rings, dumping one at operator level, the options, and `-w`, which
//! is refused because the reply is one block of text.

use uniproxy_api::{Backend, EventRing, FrontendControl, Info, Level, Response, ServerControl, ServerState, Session, StatRow, execute, parse_line};

struct Rings;

impl Backend for Rings {
    fn info(&self) -> Info {
        Info::default()
    }
    fn stats(&self) -> Vec<StatRow> {
        Vec::new()
    }
    fn servers(&self) -> Vec<ServerState> {
        Vec::new()
    }
    fn backend_names(&self) -> Vec<String> {
        Vec::new()
    }
    fn server(&mut self, _: &str, _: &str) -> Option<&mut dyn ServerControl> {
        None
    }
    fn frontend(&mut self, _: &str) -> Option<&mut dyn FrontendControl> {
        None
    }
    fn event_rings(&self) -> Vec<EventRing> {
        vec![EventRing { name: "events".into(), description: "My local buffer".into(), dropped: 3 }]
    }

    fn event_lines(&self, ring: &str) -> Option<Vec<Vec<u8>>> {
        (ring == "events").then(|| vec![b"first\tline".to_vec(), b"\x1b[31mred".to_vec(), b"last".to_vec()])
    }
}

fn run(level: Level, line: &str) -> Response {
    let mut session = Session::new(level);
    let cmd = parse_line(line).unwrap().remove(0);
    execute(&cmd, &mut session, &mut Rings)
}

#[test]
fn without_a_name_the_rings_are_listed_with_their_drops() {
    let r = run(Level::User, "show events");
    assert!(!r.error);
    assert!(r.text.contains("events"), "{}", r.text);
    assert!(r.text.contains("3 dropped, My local buffer"), "{}", r.text);
}

#[test]
fn dumping_a_ring_needs_operator_level() {
    let r = run(Level::User, "show events events");
    assert!(r.error);
    assert_eq!(r.text, "Permission denied\n");
}

#[test]
fn a_ring_is_dumped_one_line_per_event() {
    let r = run(Level::Operator, "show events events");
    assert!(!r.error, "{}", r.text);
    assert_eq!(r.text, "first\tline\n\x1b[31mred\nlast\n");
}

#[test]
fn zero_ends_the_events_with_nul() {
    let r = run(Level::Operator, "show events -0 events");
    assert_eq!(r.text, "first\tline\0\x1b[31mred\0last\0");
}

#[test]
fn sanitize_replaces_control_and_non_ascii_bytes() {
    let r = run(Level::Operator, "show events -s events");
    assert_eq!(r.text, "first line\n?[31mred\nlast\n");
}

#[test]
fn new_events_only_give_nothing_without_wait() {
    let r = run(Level::Operator, "show events -n events");
    assert!(!r.error);
    assert_eq!(r.text, "");
}

#[test]
fn wait_is_refused_with_its_reason() {
    for line in ["show events -w events", "show events -u events"] {
        let r = run(Level::Operator, line);
        assert!(r.error, "{line}");
        assert!(r.text.starts_with("show events -w is for a command socket"), "{}", r.text);
    }
}

#[test]
fn an_unknown_ring_and_a_bad_option_are_errors() {
    assert_eq!(run(Level::Operator, "show events nope").text, "No such event sink\n");
    assert!(run(Level::Operator, "show events -x events").error);
    assert!(run(Level::Operator, "show events a b").error);
}

#[test]
fn help_is_shown_at_user_level() {
    let r = run(Level::User, "show events -h");
    assert!(!r.error);
    assert!(r.text.starts_with("show events [-0hnrswu]* [<sink>]"), "{}", r.text);
}
