use super::*;
use crate::command::{Severity, StatOpts};
use crate::exec::execute;
use crate::level::Level;
use crate::{Backend, FrontendControl, Info, ServerControl, ServerState, StatRow};

struct Nothing;

impl Backend for Nothing {
    fn info(&self) -> Info {
        let mut info = Info::default();
        info.set("Version", "1.2.3");
        info
    }
    fn stats(&self) -> Vec<StatRow> {
        Vec::new()
    }
    fn servers(&self) -> Vec<ServerState> {
        Vec::new()
    }
    fn backend_names(&self) -> Vec<String> {
        vec!["app".into()]
    }
    fn server(&mut self, _: &str, _: &str) -> Option<&mut dyn ServerControl> {
        None
    }
    fn frontend(&mut self, _: &str) -> Option<&mut dyn FrontendControl> {
        None
    }
}

const UP: Duration = Duration::from_secs(93_784);

struct Client {
    talk: Talk,
    session: Session,
    is_over: bool,
}

impl Client {
    fn of(level: Level) -> Client {
        Client { talk: Talk::new(Limits::default()), session: Session::new(level), is_over: false }
    }

    /// Sends `bytes` at once, and gives what is said until more is waited for.
    fn say(&mut self, bytes: &[u8]) -> String {
        self.talk.feed(bytes);
        let mut out = String::new();
        while !self.is_over {
            match self.talk.next(&self.session) {
                Step::More => break,
                Step::Say(text) => out.push_str(text),
                Step::End(text) => {
                    out.push_str(text);
                    self.is_over = true;
                }
                Step::Run(command) => {
                    let reply = command.map_or_else(Response::default, |c| execute(&c, &mut self.session, &mut Nothing));
                    let (text, is_over) = self.talk.after(reply, &self.session, UP);
                    out.push_str(&text);
                    self.is_over = is_over;
                }
            }
        }
        out
    }
}

fn once(line: &str) -> String {
    let mut c = Client::of(Level::Admin);
    let said = c.say(line.as_bytes());
    assert!(c.is_over, "{line}: the connection is over after a line");
    said
}

#[test]
fn a_line_is_answered_and_ends_the_connection() {
    assert_eq!(once("show version\n"), "1.2.3\n\n");
    assert_eq!(once("show version\r\n"), "1.2.3\n\n");
    // Each command has its answer, and be it empty; and so has what is between two semicolons.
    assert_eq!(once("show version;set timeout cli 5;show backend\n"), "1.2.3\n\n\n# name\napp\n\n");
    assert_eq!(once("show version;\n"), "1.2.3\n\n\n");
    assert_eq!(once(" ; ;\n"), "\n\n\n");
    assert_eq!(once("\n"), "\n");
    // The next line is not read any more.
    assert_eq!(once("show version\nshow version\n"), "1.2.3\n\n");
    // What the dataplane API and others send first.
    assert_eq!(once("set severity-output number;show version\n"), "\n[6]: 1.2.3\n\n");
    assert_eq!(once("set severity-output number;disable server app/x\n"), "\n[3]: No such server.\n\n");
}

#[test]
fn a_line_that_has_not_ended_is_not_run() {
    let mut c = Client::of(Level::Admin);
    assert_eq!(c.say(b"show ver"), "");
    assert_eq!(c.say(b"sion"), "");
    assert_eq!(c.say(b"\n"), "1.2.3\n\n");
}

#[test]
fn the_prompt_is_that_of_haproxy() {
    let mut c = Client::of(Level::Admin);
    // hatop begins so, and waits for a line feed and `> ` at the end of all that comes.
    assert_eq!(c.say(b"prompt\n"), "\n> ");
    assert_eq!(c.say(b"show version\n"), "1.2.3\n\n> ");
    assert_eq!(c.say(b"show version;show version\n"), "1.2.3\n\n1.2.3\n\n> ");
    assert_eq!(c.say(b"\n"), "\n> ");
    // Two lines that come together are two lines.
    assert_eq!(c.say(b"show version\nshow version\n"), "1.2.3\n\n> 1.2.3\n\n> ");
    assert_eq!(c.say(b"prompt timed\n"), "\n[1:02:03:04]> ");
    assert_eq!(c.say(b"prompt timed\n"), "\n> ");
    assert_eq!(c.say(b"prompt i\n"), "\n");
    assert_eq!(c.say(b"show version\n"), "1.2.3\n\n");
    assert_eq!(c.say(b"prompt i timed\n"), "\n");
    assert_eq!(c.say(b"prompt p\n"), "\n[1:02:03:04]> ");
    assert_eq!(c.say(b"prompt what\n").lines().next(), Some("Usage: prompt [help | n | i | p | timed]*"));
    assert!(!c.is_over);
    assert_eq!(c.say(b"quit\n"), "");
    assert!(c.is_over);
    // `prompt` in the prompt mode ends it, and with it the connection.
    let mut c = Client::of(Level::User);
    assert_eq!(c.say(b"prompt\nprompt\n"), "\n> \n");
    assert!(c.is_over);
}

#[test]
fn a_dash_takes_the_empty_line_away() {
    assert_eq!(once("operator -;expert-mode;show cli level\n"), "Permission denied\n\noperator\n\n");
    assert_eq!(once("expert-mode on -;expert-mode\n"), "expert-mode is ON\n\n");
    assert_eq!(once("set severity-output string -;show version\n"), "[INFO]: 1.2.3\n\n");
}

#[test]
fn a_payload_follows_its_command() {
    let mut c = Client::of(Level::Admin);
    let mut run = |parts: &[&[u8]]| -> Option<Command> {
        for part in parts {
            c.talk.feed(part);
        }
        match c.talk.next(&c.session) {
            Step::Run(command) => {
                c.talk.after(Response::default(), &c.session, UP);
                command
            }
            other => panic!("{other:?}"),
        }
    };
    let set = |text: &str| Some(Command::SetSslCert { file: "a.pem".into(), payload: text.into() });
    assert_eq!(run(&[b"set ssl cert a.pem <<\n", b"one\ntw", b"o\n", b"\n"]), set("one\ntwo\n"));
    assert_eq!(run(&[b"set ssl cert a.pem <<%EOF%\n\none\n\n%EOF%\n"]), set("\none\n\n"));
    // An empty line has nothing in it, and no carriage return either.
    assert_eq!(run(&[b"set ssl cert a.pem <<\r\none\r\n\r\ntwo\n\n"]), set("one\r\n\r\ntwo\n"));
    assert_eq!(run(&[b"set ssl cert a.pem <<\n\n"]), set(""));
    // `<<` is a word of its own, and the last one.
    assert_eq!(run(&[b"echo a<<\n"]), Some(Command::Echo("a<<".into())));
    assert_eq!(run(&[b"echo << a\n"]), Some(Command::Echo("<< a".into())));
    let long = "x".repeat(LONGEST_PATTERN + 1);
    assert_eq!(run(&[format!("echo <<{long}\n").as_bytes()]), Some(Command::Echo(format!("<<{long}"))));
}

#[test]
fn the_prompt_of_a_payload_is_a_plus() {
    let mut c = Client::of(Level::Admin);
    c.say(b"prompt\n");
    assert_eq!(c.say(b"set ssl cert a <<\n"), "+ ");
    assert_eq!(c.say(b"one\n"), "+ ");
    assert_eq!(c.say(b"two\nthree\n"), "+ ");
    assert!(c.say(b"\n").ends_with("\n\n> "));
    assert_eq!(c.say(b"show version\n"), "1.2.3\n\n> ");
}

#[test]
fn the_payload_belongs_to_the_last_command_of_its_line() {
    let mut c = Client::of(Level::Admin);
    c.talk.feed(b"show stat;add map m <<\na 1\nb 2 3\n\n");
    assert_eq!(c.talk.next(&c.session), Step::Run(Some(Command::ShowStat(StatOpts::default()))));
    c.talk.after(Response::default(), &c.session, UP);
    let Step::Run(Some(Command::Map(add))) = c.talk.next(&c.session) else { panic!("no map") };
    assert!(format!("{add:?}").contains("(\"b\", \"2 3\")"), "{add:?}");
}

#[test]
fn escapes_take_the_meaning_of_what_follows() {
    assert_eq!(once("echo a\\;b;echo c\\\\;echo d\\ \\ e\n"), "a;b\n\nc\\\n\nd  e\n\n");
}

#[test]
fn what_is_kept_has_a_bound() {
    let limits = Limits { max_line_len: 20, max_payload_len: 10, max_commands: 3, ..Limits::default() };
    let end = |parts: &[&str]| {
        let mut talk = Talk::new(limits);
        let session = Session::new(Level::Admin);
        for part in parts {
            talk.feed(part.as_bytes());
            match talk.next(&session) {
                Step::End(why) => return why,
                Step::More => {}
                other => panic!("{other:?}"),
            }
        }
        panic!("nothing was wrong");
    };
    assert_eq!(end(&["0123456789", "0123456789", "0"]), LINE_TOO_LONG);
    assert_eq!(end(&["012345678901234567890\n"]), LINE_TOO_LONG);
    assert_eq!(end(&["add map m <<\n", "01234", "56789", "0"]), PAYLOAD_TOO_LONG);
    assert_eq!(end(&["add map m <<\n", "0123\n", "0123\n", "0\n"]), PAYLOAD_TOO_LONG);
    assert_eq!(end(&["a;b;c;d\n"]), TOO_MANY);
    assert_eq!(end(&["<<\n"]), PAYLOAD_ALONE);
    assert_eq!(end(&["a; <<x\n"]), PAYLOAD_ALONE);
}

#[test]
fn what_is_no_text_ends_the_connection() {
    let mut c = Client::of(Level::Admin);
    assert_eq!(c.say(b"echo \xff\n"), NO_TEXT);
    assert!(c.is_over);
}

#[test]
fn no_answer_has_an_empty_line() {
    assert_eq!(as_lines("a\n\nb\n\n\n".into()), "a\n \nb\n");
    assert_eq!(as_lines("\na".into()), " \na\n");
    assert_eq!(as_lines("a".into()), "a\n");
    assert_eq!(as_lines(String::new()), "");
    // `echo` alone.
    assert_eq!(as_lines("\n".into()), "\n");
}

#[test]
fn a_socket_begins_with_its_own_severity() {
    let mut c = Client::of(Level::User);
    c.session = Session::new(Level::User).with_severity(Severity::Number);
    assert_eq!(c.say(b"operator\n"), "[3]: Permission denied\n\n");
}

/// The master gives the commands of its clients to a worker behind words that take their rights away.
#[test]
fn a_command_that_is_passed_on_stays_one_command() {
    let limits = Limits { max_payload_len: 1000, ..Limits::default() };
    let mut talk = Talk::new(limits);
    talk.feed(b"a <<x;echo b\\;c \\\\;;set ssl cert a.pem <<end\nadmin\n\nuser;quit\nend\nshow info\\\n");
    let (session, mut seen) = (Session::new(Level::Admin), Vec::new());
    while let RawStep::Pass(raw) = talk.next_raw(false) {
        let mut other = Talk::new(limits);
        other.feed(format!("user -;{}", raw.written()).as_bytes());
        assert!(matches!(other.next(&session), Step::Run(Some(Command::Glued(_)))), "{raw:?}");
        let Step::Run(command) = other.next(&session) else { panic!("{raw:?}") };
        assert_eq!((other.next(&session), other.is_last()), (Step::More, true), "{raw:?}");
        seen.push(command.map(|c| format!("{c:?}")).unwrap_or_default());
    }
    assert_eq!(seen.len(), 5, "{seen:?}");
    assert!(seen[0].contains("\"<<x\"") && seen[1].contains("b;c") && seen[2].is_empty() && seen[4].contains("ShowInfo"), "{seen:?}");
}

#[test]
fn the_rest_of_a_line_goes_along_or_is_left_out() {
    let mut talk = Talk::new(Limits::default());
    talk.feed(b"a;b \\; c;set map x <<\nk v\n\na;b;c <<\nd\n\ne\nf");
    let RawStep::Pass(first) = talk.next_raw(false) else { panic!() };
    let RawStep::Pass(all) = talk.whole_line(first) else { panic!() };
    assert_eq!(all.written(), "a;b \\; c;set map x <<\nk v\n\n");
    assert!(matches!(talk.next_raw(false), RawStep::Pass(raw) if raw.text == "a"));
    talk.skip_line();
    assert!(matches!(talk.next_raw(false), RawStep::Pass(raw) if raw.text == "e" && raw.payload.is_none()));
    assert_eq!((talk.next_raw(false), talk.into_rest()), (RawStep::More, b"f".to_vec()));
}
