#![no_main]

//! The conversation on a command socket: the commands do not depend on how the bytes were cut on their way,
//! it always comes to an end, and an answer has no empty line before its last one. A command that is passed on to
//! another connection is one command there, whatever stands before it.

use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use uniproxy_api::{Command, Level, Limits, RawStep, Response, Session, Step, Talk};

const LIMITS: Limits = Limits { max_line_len: 200, max_commands: 16, max_args: 64, max_payload_len: 300 };

fn commands<'a>(parts: impl Iterator<Item = &'a [u8]>) -> (Vec<String>, bool) {
    let (mut talk, session) = (Talk::new(LIMITS), Session::new(Level::Admin));
    let mut all = Vec::new();
    for part in parts {
        talk.feed(part);
        loop {
            match talk.next(&session) {
                Step::More => break,
                Step::Say(_) => {}
                Step::End(_) => return (all, true),
                // The connection is kept open here, whatever the session says.
                Step::Run(command) => {
                    all.push(format!("{command:?}"));
                    talk.after(Response::default(), &session, Duration::ZERO);
                }
            }
        }
    }
    (all, false)
}

fn pass_on(data: &[u8]) {
    let (mut talk, session) = (Talk::new(LIMITS), Session::new(Level::Admin));
    talk.feed(data);
    while let RawStep::Pass(raw) = talk.next_raw(false) {
        let mut other = Talk::new(Limits { max_line_len: 1000, max_payload_len: 1000, ..LIMITS });
        other.feed(format!("user -;{}", raw.written()).as_bytes());
        assert!(matches!(other.next(&session), Step::Run(Some(Command::Glued(_)))));
        assert!(matches!(other.next(&session), Step::Run(_)));
        assert_eq!(other.next(&session), Step::More);
        assert!(other.is_last() && other.into_rest().is_empty());
    }
}

fuzz_target!(|data: &[u8]| {
    pass_on(data);
    let whole = commands(std::iter::once(data));
    assert_eq!(commands(data.chunks(1)), whole);
    assert_eq!(commands(data.chunks(7)), whole);
    assert!(whole.0.len() <= data.len());

    let mut talk = Talk::new(LIMITS);
    let text = String::from_utf8_lossy(data).into_owned();
    if text != "\n" {
        let (said, _) = talk.after(Response { text, ..Response::default() }, &Session::new(Level::User), Duration::ZERO);
        assert!(said.ends_with('\n') && !said[..said.len() - 1].contains("\n\n"));
    }
});
