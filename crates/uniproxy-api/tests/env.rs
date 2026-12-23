//! `show env`: the variables of the process, sorted, with the values of secrets hidden, and its
//! level (operator, as in HAProxy).

use uniproxy_api::{Backend, Info, Level, Response, ServerControl, Session, StatRow, ServerState, FrontendControl, execute, parse_line};

struct Fake(Vec<(String, String)>);

impl Backend for Fake {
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
    fn env(&self) -> Vec<(String, String)> {
        self.0.clone()
    }
}

fn run(line: &str, level: Level) -> Response {
    let mut fake = Fake(vec![
        ("PATH".into(), "/usr/bin".into()),
        ("DB_PASSWORD".into(), "hunter2".into()),
        ("API_TOKEN".into(), "abc".into()),
        ("HOME".into(), "/home/u".into()),
    ]);
    let mut session = Session::new(level);
    let cmd = parse_line(line).unwrap().remove(0);
    execute(&cmd, &mut session, &mut fake)
}

#[test]
fn show_env_lists_sorted_variables_and_hides_secrets() {
    let r = run("show env", Level::Operator);
    assert!(!r.error, "{}", r.text);
    assert_eq!(r.text, "API_TOKEN=<hidden>\nDB_PASSWORD=<hidden>\nHOME=/home/u\nPATH=/usr/bin\n");
    assert!(!r.text.contains("hunter2"));
}

#[test]
fn show_env_one_variable_or_not_found() {
    assert_eq!(run("show env HOME", Level::Admin).text, "HOME=/home/u\n");
    assert_eq!(run("show env DB_PASSWORD", Level::Operator).text, "DB_PASSWORD=<hidden>\n");
    let missing = run("show env NOPE", Level::Operator);
    assert!(missing.error);
    assert_eq!(missing.text, "Variable not found\n");
    // Names are matched whole: a prefix of a name is not that name.
    assert!(run("show env HOM", Level::Operator).error);
}

#[test]
fn show_env_needs_operator_level() {
    let r = run("show env", Level::User);
    assert!(r.error);
    assert_eq!(r.text, "Permission denied\n");
}
