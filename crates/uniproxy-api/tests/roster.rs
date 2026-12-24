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

#[test]
fn add_server_help_names_the_keywords_after_its_header() {
    struct Keywords;
    impl uniproxy_api::Backend for Keywords {
        fn info(&self) -> uniproxy_api::Info {
            Default::default()
        }
        fn stats(&self) -> Vec<uniproxy_api::StatRow> {
            Vec::new()
        }
        fn servers(&self) -> Vec<uniproxy_api::ServerState> {
            Vec::new()
        }
        fn backend_names(&self) -> Vec<String> {
            Vec::new()
        }
        fn server(&mut self, _: &str, _: &str) -> Option<&mut dyn uniproxy_api::ServerControl> {
            None
        }
        fn frontend(&mut self, _: &str) -> Option<&mut dyn uniproxy_api::FrontendControl> {
            None
        }
        fn roster(&mut self) -> Option<&mut dyn uniproxy_api::Roster> {
            Some(self)
        }
    }
    impl uniproxy_api::Roster for Keywords {
        fn keywords(&self) -> Vec<&'static str> {
            vec!["weight", "check"]
        }
        fn add(&mut self, _: &uniproxy_api::ServerRef, _: &[String]) -> Result<Vec<String>, String> {
            Err("not here".into())
        }
        fn del(&mut self, _: &uniproxy_api::ServerRef) -> Result<(), String> {
            Err("not here".into())
        }
        fn purge(&mut self, _: &uniproxy_api::ServerRef) -> Result<bool, String> {
            Err("not here".into())
        }
        fn purge_all(&mut self, _: &str) -> Result<uniproxy_api::Purged, String> {
            Err("not here".into())
        }
    }
    let out = uniproxy_api::execute(&uniproxy_api::parse_text("add server help").unwrap()[0], &mut uniproxy_api::Session::new(uniproxy_api::Level::Admin), &mut Keywords).text;
    assert_eq!(out, "List of keywords supported for dynamic server:\nweight\ncheck\n");
}
