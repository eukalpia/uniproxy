//! `add server`, `del server` and `purge server`: what the parser makes of them, and the answers.

use uniproxy_api::{Command, Level, RosterCmd, ServerRef, parse_line};

fn one(line: &str) -> Command {
    let mut cmds = parse_line(line).unwrap_or_else(|e| panic!("{line:?} failed: {e}"));
    assert_eq!(cmds.len(), 1, "{line:?} should give one command: {cmds:?}");
    cmds.remove(0)
}

fn app(server: &str) -> ServerRef {
    ServerRef { backend: "app".into(), server: server.into() }
}

#[test]
fn the_words_of_a_new_server_stay_as_they_are() {
    let words = |line: &str| match one(line) {
        Command::Roster(RosterCmd::Add { server, words }) if server == app("s1") => words,
        other => panic!("{line}: {other:?}"),
    };
    assert_eq!(words("add server app/s1 10.0.0.1:80 weight 3 check"), ["10.0.0.1:80", "weight", "3", "check"]);
    assert_eq!(words(r"add server app/s1 10.0.0.1:80 cookie a\ b\;c"), ["10.0.0.1:80", "cookie", "a b;c"]);
    assert!(words("add server app/s1").is_empty(), "who adds it says what is missing");
}

#[test]
fn each_command_names_what_it_is_for() {
    assert_eq!(one("add server help"), Command::Roster(RosterCmd::Help));
    assert_eq!(one("del server app/s1"), Command::Roster(RosterCmd::Del(app("s1"))));
    assert_eq!(one("purge server app/s1"), Command::Roster(RosterCmd::Purge(app("s1"))));
    assert_eq!(one("purge all servers app"), Command::Roster(RosterCmd::PurgeAll { backend: "app".into() }));
    for line in ["add server", "add server app", "add server /s1", "del server", "del server app/", "del server app/s1 now", "purge server app/s1 s2", "purge all servers", "purge all servers app web"] {
        assert!(matches!(one(line), Command::Invalid { .. }), "{line}: {:?}", one(line));
    }
}

/// All of them change what the proxy does; only the list of keywords is for everyone.
#[test]
fn changing_the_servers_is_for_the_administrator() {
    for line in ["add server app/s1 10.0.0.1:80", "del server app/s1", "purge server app/s1", "purge all servers app"] {
        assert_eq!(one(line).required_level(), Level::Admin, "{line}");
    }
}
