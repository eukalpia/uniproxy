//! The conversation on a connection of a command socket, as `cli.c` of HAProxy holds it on its stats
//! socket; without the connection. Whoever has that gives what comes to [`Talk::feed`], does what
//! [`Talk::next`] says, and sends what [`Talk::after`] makes of the answers.
//!
//! - A line has commands with `;` between them. They are run one after the other, and an empty line follows
//!   each answer, also that of a command which says nothing: so a script can tell the answers apart.
//! - A connection is over after its first line, unless the session is interactive (`prompt`).
//! - A line whose last word begins with `<<` is followed by the payload of its last command, up to a line
//!   with the word after `<<`, or up to an empty one.

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::time::Duration;

use crate::command::Command;
use crate::exec::{Response, Session};
use crate::parse::{Limits, parse_command};

/// The longest pattern after `<<`. With a longer one it is a word like any other.
const LONGEST_PATTERN: usize = 64;

/// What to do next.
#[derive(Debug, PartialEq, Eq)]
pub enum Step {
    /// Wait for more: everything that has come is done.
    More,
    /// Send this, and go on.
    Say(&'static str),
    /// Have this command executed, and give the answer to [`Talk::after`]. `None`: between two `;` there was
    /// nothing, which has an empty answer.
    Run(Option<Command>),
    /// Send this and close the connection: what comes after it cannot be read.
    End(&'static str),
}

/// See the head of this file.
#[derive(Debug)]
pub struct Talk {
    limits: Limits,
    /// What has come. It is read up to `at`, and there is no end of a line up to `seen`.
    input: Vec<u8>,
    at: usize,
    seen: usize,
    /// The commands of the line that is run now.
    line: VecDeque<String>,
    /// The command that is run now is the last one of its line.
    is_last: bool,
    payload: Option<Payload>,
    /// Something has come since a payload was asked for.
    is_news: bool,
}

#[derive(Debug, Default)]
struct Payload {
    /// The line that ends it.
    pattern: Vec<u8>,
    text: Vec<u8>,
    is_whole: bool,
}

const LINE_TOO_LONG: &str = "The command line is too big.\n";
const PAYLOAD_TOO_LONG: &str = "The payload is too big. Please change 'api.max_payload' in the configuration to use a bigger payload.\n";
const PAYLOAD_ALONE: &str = "The payload cannot be passed without command.\n";
const NO_TEXT: &str = "The commands must be UTF-8 text.\n";
const TOO_MANY: &str = "Too many commands on one line.\n";

impl Talk {
    pub fn new(limits: Limits) -> Talk {
        Talk { limits, input: Vec::new(), at: 0, seen: 0, line: VecDeque::new(), is_last: false, payload: None, is_news: false }
    }

    /// From now on, for the lines and payloads that come.
    pub fn set_limits(&mut self, limits: Limits) {
        self.limits = limits;
    }

    /// Takes what has come. It is bounded by whoever receives: no more before [`Step::More`].
    pub fn feed(&mut self, bytes: &[u8]) {
        self.input.drain(..self.at);
        self.seen -= self.at;
        self.at = 0;
        self.input.extend_from_slice(bytes);
        self.is_news = true;
    }

    pub fn next(&mut self, session: &Session) -> Step {
        loop {
            if self.payload.as_ref().is_some_and(|p| !p.is_whole) {
                if let Err(why) = self.gather() {
                    return Step::End(why);
                }
                if self.payload.as_ref().is_some_and(|p| !p.is_whole) {
                    // Once for all that has come together.
                    let asks = session.prompt().0 && std::mem::take(&mut self.is_news);
                    return if asks { Step::Say("+ ") } else { Step::More };
                }
            }
            if let Some(text) = self.line.pop_front() {
                self.is_last = self.line.is_empty();
                return self.command(&text);
            }
            match self.take_line(self.limits.max_line_len) {
                Err(()) => return Step::End(LINE_TOO_LONG),
                Ok(None) => return Step::More,
                Ok(Some(line)) => {
                    if let Err(why) = self.begin(line) {
                        return Step::End(why);
                    }
                }
            }
        }
    }

    fn command(&mut self, text: &str) -> Step {
        let payload = if self.is_last { self.payload.take() } else { None };
        let Ok(payload) = payload.map(|p| String::from_utf8(p.text)).transpose() else { return Step::End(NO_TEXT) };
        match parse_command(text, payload.as_deref(), &self.limits) {
            Ok(command) => Step::Run(command),
            Err(_) => Step::End(TOO_MANY),
        }
    }

    /// Cuts a line into its commands, and finds out whether a payload follows.
    fn begin(&mut self, mut line: Vec<u8>) -> Result<(), &'static str> {
        if line.last() == Some(&b'\r') {
            line.pop();
        }
        let line = String::from_utf8(line).map_err(|_| NO_TEXT)?;
        let mut commands: Vec<&str> = split(&line);
        if commands.len() > self.limits.max_commands {
            return Err(TOO_MANY);
        }
        if let Some(last) = commands.last_mut()
            && let Some((command, pattern)) = payload_of(last)
        {
            if command.trim_matches([' ', '\t']).is_empty() {
                return Err(PAYLOAD_ALONE);
            }
            self.payload = Some(Payload { pattern: pattern.into(), ..Payload::default() });
            *last = command;
        }
        self.line = commands.into_iter().map(str::to_owned).collect();
        Ok(())
    }

    /// Takes the lines of the payload that have come.
    fn gather(&mut self) -> Result<(), &'static str> {
        let Some(mut payload) = self.payload.take() else { return Ok(()) };
        let most = self.limits.max_payload_len;
        while !payload.is_whole {
            // (A line that has not ended yet counts too: no more is read than may be kept.)
            let Some(line) = self.take_line(most - payload.text.len()).map_err(|()| PAYLOAD_TOO_LONG)? else { break };
            if line == payload.pattern {
                payload.is_whole = true;
            } else if payload.text.len() + line.len() + 1 > most {
                return Err(PAYLOAD_TOO_LONG);
            } else {
                payload.text.extend_from_slice(&line);
                payload.text.push(b'\n');
            }
        }
        self.payload = Some(payload);
        Ok(())
    }

    /// The next line without its end; `None`: it has not ended yet. `Err`: it is longer than `most`.
    fn take_line(&mut self, most: usize) -> Result<Option<Vec<u8>>, ()> {
        let end = self.input[self.seen..].iter().position(|&b| b == b'\n').map(|n| self.seen + n);
        self.seen = end.unwrap_or(self.input.len());
        if self.seen - self.at > most {
            return Err(());
        }
        let Some(end) = end else { return Ok(None) };
        let line = self.input[self.at..end].to_vec();
        self.at = end + 1;
        self.seen = self.at;
        Ok(Some(line))
    }

    /// What to send as the answer to the command that has run, and whether the connection is over then.
    /// `up`: how long the process has run, for `prompt timed`.
    pub fn after(&mut self, reply: Response, session: &Session, up: Duration) -> (String, bool) {
        let mut out = as_lines(reply.text);
        if reply.close {
            return (out, true);
        }
        match session.prompt() {
            (false, _) if reply.glued => {}
            (false, _) => out.push('\n'),
            (true, _) if !self.is_last => out.push('\n'),
            (true, false) => out.push_str("\n> "),
            (true, true) => {
                let s = up.as_secs();
                let _ = write!(out, "\n[{}:{:02}:{:02}:{:02}]> ", s / 86400, s / 3600 % 24, s / 60 % 60, s % 60);
            }
        }
        (out, self.is_last && !session.is_interactive())
    }
}

/// An answer that ends with one line feed and has no empty line: such a line says that it is over.
fn as_lines(text: String) -> String {
    let mut text = text;
    if text.is_empty() {
        return text;
    }
    text.truncate(text.trim_end_matches('\n').len());
    text.push('\n');
    if text.starts_with('\n') && text.len() > 1 || text.contains("\n\n") {
        return text.split_inclusive('\n').map(|line| if line == "\n" { " \n" } else { line }).collect();
    }
    text
}

/// The commands of a line: `\` takes the meaning from the `;` after it.
fn split(line: &str) -> Vec<&str> {
    let (mut all, mut from, mut is_escaped) = (Vec::new(), 0, false);
    for (at, b) in line.bytes().enumerate() {
        match b {
            _ if is_escaped => is_escaped = false,
            b'\\' => is_escaped = true,
            b';' => {
                all.push(&line[from..at]);
                from = at + 1;
            }
            _ => {}
        }
    }
    all.push(&line[from..]);
    all
}

/// The last command without its last word, and the pattern in that, if it begins with `<<`.
fn payload_of(command: &str) -> Option<(&str, &str)> {
    let at = command.rfind([' ', '\t']).map_or(0, |at| at + 1);
    let pattern = command[at..].strip_prefix("<<").filter(|p| p.len() <= LONGEST_PATTERN)?;
    Some((&command[..at], pattern))
}

#[cfg(test)]
mod tests;
