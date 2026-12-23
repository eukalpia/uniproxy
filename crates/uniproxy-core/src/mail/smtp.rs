//! The SMTP dialogue of an alert, without I/O: bytes of replies in, bytes of commands out.
//!
//! One message goes to one server: `220` greeting, `EHLO`, `MAIL FROM`, `RCPT TO` for each
//! recipient, `DATA`, `354`, the message with dot-stuffing and a lone `.`, `250`, `QUIT`. There is
//! no `STARTTLS` and no `AUTH`: HAProxy's mailers did not have them either, so the mail server
//! must accept this host.

/// Longest reply line, with its CRLF. RFC 5321 says 512; this is looser and still small.
pub const MAX_LINE: usize = 1000;
/// Most lines in one reply.
pub const MAX_LINES: usize = 64;
/// Most unread bytes kept while a reply is incomplete.
pub const MAX_BUFFERED: usize = 16 * 1024;
/// Longest reply text kept for the message of a failure.
const MAX_TEXT: usize = 200;

/// What the caller does after [`Dialogue::feed`].
#[derive(Debug, PartialEq, Eq)]
pub enum Step {
    /// No complete reply yet: read more.
    Wait,
    /// Send these bytes, then ask again with [`Dialogue::feed`] and no input.
    Write(Vec<u8>),
    /// The server took the message. Send these bytes (`QUIT`) if you like; nothing is waited for.
    Delivered(Vec<u8>),
    /// The dialogue failed; the text says why, and is fit for a log line.
    Failed(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Greeting,
    Ehlo,
    MailFrom,
    /// Index of the recipient that was sent last.
    Rcpt(usize),
    Data,
    Body,
}

/// One message to one server.
#[derive(Debug)]
pub struct Dialogue {
    state: State,
    hostname: String,
    from: String,
    to: Vec<String>,
    /// The message as it is sent after `354`: lines with CRLF, no dot line at the end.
    data: Vec<u8>,
    input: Vec<u8>,
    done: bool,
}

impl Dialogue {
    /// `data` is the whole message, headers and body. Every address and the host name must be free
    /// of spaces, angle brackets and line ends; the caller checks them at load time, and this
    /// checks them again because a command with a line end in it is a second command.
    pub fn new(hostname: &str, from: &str, to: &[String], data: &[u8]) -> Result<Dialogue, String> {
        if !clean(hostname) || !clean(from) || to.is_empty() || !to.iter().all(|t| clean(t)) {
            return Err("an address has a space, a line end or an angle bracket".into());
        }
        let mut data = data.to_vec();
        if !data.ends_with(b"\r\n") {
            data.extend_from_slice(b"\r\n");
        }
        Ok(Dialogue {
            state: State::Greeting,
            hostname: hostname.to_string(),
            from: from.to_string(),
            to: to.to_vec(),
            data,
            input: Vec::new(),
            done: false,
        })
    }

    /// Adds `bytes` from the server and handles the next complete reply, if there is one. Call it
    /// again with no bytes until it answers `Wait`: replies that came in one read are handled one
    /// at a time.
    pub fn feed(&mut self, bytes: &[u8]) -> Step {
        if self.done {
            return Step::Wait;
        }
        self.input.extend_from_slice(bytes);
        if self.input.len() > MAX_BUFFERED {
            return self.fail("the server sent more than the replies can be");
        }
        match scan(&self.input) {
            Err(why) => self.fail(why),
            Ok(None) => Step::Wait,
            Ok(Some((used, code, text))) => {
                self.input.drain(..used);
                self.reply(code, &text)
            }
        }
    }

    fn reply(&mut self, code: u16, text: &str) -> Step {
        if code == 421 {
            return self.fail(format!("the server is closing: {code} {text}"));
        }
        match (self.state, code) {
            (State::Greeting, 220) => {
                self.state = State::Ehlo;
                command(format!("EHLO {}", self.hostname))
            }
            (State::Ehlo, 250) => {
                self.state = State::MailFrom;
                command(format!("MAIL FROM:<{}>", self.from))
            }
            (State::MailFrom, 250) => {
                self.state = State::Rcpt(0);
                command(format!("RCPT TO:<{}>", self.to[0]))
            }
            (State::Rcpt(i), 250 | 251) => {
                if i + 1 < self.to.len() {
                    self.state = State::Rcpt(i + 1);
                    command(format!("RCPT TO:<{}>", self.to[i + 1]))
                } else {
                    self.state = State::Data;
                    command("DATA".into())
                }
            }
            (State::Data, 354) => {
                self.state = State::Body;
                let mut out = dot_stuff(&self.data);
                out.extend_from_slice(b".\r\n");
                Step::Write(out)
            }
            (State::Body, 250) => {
                self.done = true;
                Step::Delivered(b"QUIT\r\n".to_vec())
            }
            _ => {
                let at = describe(self.state);
                self.fail(format!("refused at {at}: {code} {text}"))
            }
        }
    }

    fn fail(&mut self, why: impl Into<String>) -> Step {
        self.done = true;
        Step::Failed(why.into())
    }

    /// The server closed the connection before the end of the dialogue.
    pub fn closed(&self) -> Option<String> {
        (!self.done).then(|| format!("the connection was closed at {}", describe(self.state)))
    }
}

fn command(line: String) -> Step {
    let mut out = line.into_bytes();
    out.extend_from_slice(b"\r\n");
    Step::Write(out)
}

fn describe(state: State) -> &'static str {
    match state {
        State::Greeting => "the greeting",
        State::Ehlo => "EHLO",
        State::MailFrom => "MAIL FROM",
        State::Rcpt(_) => "RCPT TO",
        State::Data => "DATA",
        State::Body => "the end of the message",
    }
}

/// Addresses and names that go into a command: no space, no control character, no angle bracket.
fn clean(s: &str) -> bool {
    !s.is_empty() && s.len() <= 254 && s.bytes().all(|b| b > b' ' && b != 0x7f && b != b'<' && b != b'>')
}

/// Finds the first complete reply in `input`: its length with the line ends, its code and its
/// text. `Ok(None)`: it is not complete yet. Lines are bounded, and a reply has `MAX_LINES` at most.
/// The text of a multi-line reply is its lines joined with spaces.
pub fn scan(input: &[u8]) -> Result<Option<(usize, u16, String)>, &'static str> {
    let mut at = 0;
    let mut code: Option<u16> = None;
    let mut text = String::new();
    let mut lines = 0;
    while let Some(rel) = input[at..].iter().position(|&b| b == b'\n') {
        let raw = &input[at..at + rel];
        if raw.len() > MAX_LINE {
            return Err("a reply line is too long");
        }
        let line = raw.strip_suffix(b"\r").unwrap_or(raw);
        at += rel + 1;
        lines += 1;
        if lines > MAX_LINES {
            return Err("a reply has too many lines");
        }
        let (c, last, rest) = head(line)?;
        match code {
            None => code = Some(c),
            Some(first) if first != c => return Err("the lines of a reply have different codes"),
            Some(_) => {}
        }
        if !rest.is_empty() {
            if !text.is_empty() {
                text.push(' ');
            }
            push_text(&mut text, rest);
        }
        if last {
            return Ok(Some((at, code.unwrap_or(0), text)));
        }
    }
    if input.len() - at > MAX_LINE {
        return Err("a reply line is too long");
    }
    Ok(None)
}

/// `NNN text`, `NNN-text`, or `NNN` alone: the code, whether this line ends the reply, and the text.
fn head(line: &[u8]) -> Result<(u16, bool, &[u8]), &'static str> {
    let bad = "a reply line does not start with a code";
    if line.len() < 3 || !line[..3].iter().all(u8::is_ascii_digit) {
        return Err(bad);
    }
    let code = u16::from(line[0] - b'0') * 100 + u16::from(line[1] - b'0') * 10 + u16::from(line[2] - b'0');
    match line.get(3) {
        None => Ok((code, true, &[])),
        Some(b' ') => Ok((code, true, &line[4..])),
        Some(b'-') => Ok((code, false, &line[4..])),
        Some(_) => Err(bad),
    }
}

/// Keeps printable ASCII of a reply, up to `MAX_TEXT` characters: a reply is text from a stranger.
fn push_text(out: &mut String, bytes: &[u8]) {
    for &b in bytes {
        if out.len() >= MAX_TEXT {
            break;
        }
        out.push(if (0x20..0x7f).contains(&b) { char::from(b) } else { '?' });
    }
}

/// The message with a dot at the start of each line doubled, as `DATA` needs it.
pub fn dot_stuff(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 16);
    let mut line_start = true;
    for &b in data {
        if line_start && b == b'.' {
            out.push(b'.');
        }
        out.push(b);
        line_start = b == b'\n';
    }
    out
}
