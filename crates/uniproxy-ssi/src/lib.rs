//! Server Side Includes, as nginx knows them, in a page that comes in pieces, without any I/O.
//!
//! A page may include others of its site (`<!--#include virtual="/menu.html" -->`), show what is known of the
//! request (`echo`), and have parts that are only shown sometimes (`if`). [`Page`] takes the page piece by
//! piece and gives what the client gets; when it comes to an include it says so and waits for its text.
//!
//! What a visitor sends can never become a command or choose what is included: values are put into the page
//! after it has been read, with HTML escaped unless the page says otherwise, and the address of an include is
//! what stands in the page and nothing else. No program is ever run (`exec`).
//!
//! Everything is bounded: a command has [`LONGEST`] bytes at most, and only the beginning of one is ever held
//! back.

#![forbid(unsafe_code)]

mod command;
mod condition;

use std::fmt::Write as _;

use command::{Command, Found};

/// The longest command, with its brackets. What is longer is text.
pub const LONGEST: usize = 2048;
/// The most variables that a page may set, and the longest value of one.
pub const MOST_VARIABLES: usize = 64;
pub const LONGEST_VALUE: usize = 4096;
/// The most `if` in each other.
pub const MOST_IFS: usize = 16;

/// How a command begins, and how it ends.
const OPEN: &[u8] = b"<!--#";
const CLOSE: &[u8] = b"-->";

/// What a page shows in the place of a command that has failed.
const FAILED: &[u8] = b"[an error occurred while processing the directive]";

/// What is known of the request: the variables that the page has not set itself.
pub trait Variables {
    /// `None`: there is none of that name.
    fn get(&self, name: &str) -> Option<Vec<u8>>;
}

/// What [`Page::pull`] has come to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pull {
    /// There is more to come without a new piece.
    More,
    /// The next piece is wanted, or this was all.
    Wants,
    /// This address of the site is to be included: a path, and maybe a query. Nothing comes until
    /// [`Page::included`] was told.
    Include(String),
}

/// A page on its way.
pub struct Page {
    /// Failures leave nothing in the page.
    silent: bool,
    /// Where relative addresses begin: a path that ends with a slash.
    base: String,
    /// What has come, and how much of it is done with.
    text: Vec<u8>,
    done: usize,
    /// The text of an include, and how much of it is gone.
    insert: Vec<u8>,
    inserted: usize,
    /// An include is waited for.
    waits: bool,
    set: Vec<(String, Vec<u8>)>,
    failed: Vec<u8>,
    ifs: Vec<If>,
    /// So many more were begun in the last of them than there may be. Nothing of those is shown.
    beyond: usize,
    /// A command has come.
    had_command: bool,
}

/// An `if` whose `endif` has not come.
struct If {
    /// What is around it is shown.
    around: bool,
    /// One of its parts was shown already.
    had: bool,
    /// This part is shown.
    shown: bool,
    /// The `else` has come.
    last: bool,
}

impl Page {
    /// `path`: that of the page itself. `silent`: a command that fails leaves nothing in the page.
    pub fn new(path: &str, silent: bool) -> Page {
        let dir = path.rfind('/').map_or("/", |at| &path[..=at]);
        Page {
            silent,
            base: dir.to_owned(),
            text: Vec::new(),
            done: 0,
            insert: Vec::new(),
            inserted: 0,
            waits: false,
            set: Vec::new(),
            failed: FAILED.to_vec(),
            ifs: Vec::new(),
            beyond: 0,
            had_command: false,
        }
    }

    /// Takes the next piece of the page.
    pub fn push(&mut self, piece: &[u8]) {
        self.text.drain(..self.done);
        self.done = 0;
        self.text.extend_from_slice(piece);
    }

    /// The text of the include that was asked for. `None`: it could not be had.
    pub fn included(&mut self, text: Option<Vec<u8>>) {
        self.waits = false;
        match text {
            Some(text) => (self.insert, self.inserted) = (text, 0),
            None => self.fail(),
        }
    }

    /// Appends to `out` what the client gets, and stops soon after `enough` bytes. `last`: no piece comes after
    /// those that were pushed.
    pub fn pull(&mut self, out: &mut Vec<u8>, enough: usize, last: bool, vars: &dyn Variables) -> Pull {
        let had = out.len();
        loop {
            let room = enough.saturating_sub(out.len() - had);
            if self.inserted < self.insert.len() {
                let end = self.insert.len().min(self.inserted.saturating_add(room));
                out.extend_from_slice(&self.insert[self.inserted..end]);
                self.inserted = end;
                if end < self.insert.len() {
                    return Pull::More;
                }
                (self.insert, self.inserted) = (Vec::new(), 0);
                continue;
            }
            if self.waits || self.done == self.text.len() {
                return Pull::Wants;
            }
            if room == 0 {
                return Pull::More;
            }
            let rest = &self.text[self.done..];
            let begins = memchr::memmem::find(rest, OPEN);
            // The text before it, or all if there is no command. The end of it may be the beginning of one.
            let plain = begins.unwrap_or_else(|| if last { rest.len() } else { rest.len() - begun(rest) });
            if plain > 0 {
                let n = plain.min(room);
                if self.is_shown() {
                    out.extend_from_slice(&rest[..n]);
                }
                self.done += n;
                continue;
            }
            if begins.is_none() {
                return Pull::Wants;
            }
            match command::find(rest) {
                Found::Open if !last => return Pull::Wants,
                Found::Open | Found::None => {
                    if self.is_shown() {
                        out.extend_from_slice(OPEN);
                    }
                    self.done += OPEN.len();
                }
                Found::Whole { len, inner } => {
                    // (The command lies in the text, and changes nothing there.)
                    let text = std::mem::take(&mut self.text);
                    let address = self.run(Command::parse(&text[self.done..][inner]), vars, out);
                    self.text = text;
                    self.done += len;
                    self.had_command = true;
                    if let Some(address) = address {
                        self.waits = true;
                        return Pull::Include(address);
                    }
                }
            }
        }
    }

    /// Whether there was a command so far. Without one the page is the same for everybody.
    pub fn had_command(&self) -> bool {
        self.had_command
    }

    /// How many bytes wait here for what comes behind them.
    pub fn waiting(&self) -> usize {
        self.text.len() - self.done
    }

    fn is_shown(&self) -> bool {
        self.beyond == 0 && self.ifs.last().is_none_or(|i| i.shown)
    }

    /// Shows that a command has failed.
    fn fail(&mut self) {
        if !self.silent {
            (self.insert, self.inserted) = (self.failed.clone(), 0);
        }
    }

    /// Carries a command out. Returns the address of an include.
    fn run(&mut self, command: Result<Command<'_>, command::Wrong>, vars: &dyn Variables, out: &mut Vec<u8>) -> Option<String> {
        // What is not shown is not looked at, but where it ends is.
        if !self.is_shown() && !matches!(command, Ok(Command::If(_) | Command::Elif(_) | Command::Else | Command::Endif)) {
            return None;
        }
        let command = match command {
            Ok(command) => command,
            Err(command::Wrong) => {
                self.fail();
                return None;
            }
        };
        let good = match command {
            Command::Include(address) => match self.address(&address) {
                Some(address) => return Some(address),
                None => false,
            },
            Command::Echo { var, encoding, default } => {
                let value = self.value(&var, vars).unwrap_or(default);
                encoding.write(&value, out);
                true
            }
            Command::Set { var, value } => {
                let value = self.expand(value, vars).filter(|value| value.len() <= LONGEST_VALUE);
                let known = self.set.iter().position(|(name, _)| *name == var);
                match (value, known) {
                    (Some(value), Some(at)) => self.set[at].1 = value,
                    (Some(value), None) if self.set.len() < MOST_VARIABLES => self.set.push((var, value)),
                    _ => {
                        self.fail();
                        return None;
                    }
                }
                true
            }
            Command::Errors(text) => {
                self.failed = text;
                true
            }
            // (Where it ends is seen all the same. The page hears of it once.)
            Command::If(_) if self.ifs.len() >= MOST_IFS => {
                let is_heard = self.is_shown();
                self.beyond += 1;
                !is_heard
            }
            Command::Elif(_) | Command::Else if self.beyond > 0 => true,
            Command::Endif if self.beyond > 0 => {
                self.beyond -= 1;
                true
            }
            Command::If(condition) => {
                let around = self.is_shown();
                let holds = around.then(|| condition::holds(condition, &|text| self.expand(text, vars)));
                let shown = holds.flatten().unwrap_or(false);
                self.ifs.push(If { around, had: shown, shown, last: false });
                !matches!(holds, Some(None))
            }
            Command::Elif(condition) => {
                let asks = self.ifs.last().is_some_and(|i| i.around && !i.had && !i.last);
                let holds = asks.then(|| condition::holds(condition, &|text| self.expand(text, vars)));
                match self.ifs.last_mut() {
                    Some(i) if !i.last => {
                        i.shown = holds.flatten().unwrap_or(false);
                        i.had |= i.shown;
                        !matches!(holds, Some(None))
                    }
                    // (Behind the `else`. In what is not shown nobody hears of it.)
                    Some(i) => !i.around,
                    None => false,
                }
            }
            Command::Else => match self.ifs.last_mut() {
                Some(i) if !i.last => {
                    i.shown = i.around && !i.had;
                    i.last = true;
                    true
                }
                Some(i) => !i.around,
                None => false,
            },
            Command::Endif => self.ifs.pop().is_some(),
        };
        if !good {
            self.fail();
        }
        None
    }

    fn value(&self, name: &str, vars: &dyn Variables) -> Option<Vec<u8>> {
        self.set.iter().find(|(n, _)| n == name).map(|(_, value)| value.clone()).or_else(|| vars.get(name))
    }

    /// `text` with the values of `$name` and `${name}` in their places. One that is not there is empty. `None`: it has
    /// become too long before its end.
    fn expand(&self, text: &[u8], vars: &dyn Variables) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(text.len());
        let mut rest = text;
        while let Some((&b, after)) = rest.split_first() {
            if out.len() > LONGEST_VALUE {
                return None;
            }
            rest = after;
            match b {
                b'\\' => {
                    if let Some((&escaped, after)) = rest.split_first() {
                        out.push(escaped);
                        rest = after;
                    }
                }
                b'$' => {
                    let braces = rest.first() == Some(&b'{');
                    let name = &rest[usize::from(braces)..];
                    let len = name.iter().take_while(|b| command::is_word(**b)).count();
                    let closed = !braces || name.get(len) == Some(&b'}');
                    if len == 0 || !closed {
                        out.push(b'$');
                        continue;
                    }
                    let known = std::str::from_utf8(&name[..len]).ok().and_then(|name| self.value(name, vars));
                    out.extend(known.unwrap_or_default());
                    rest = &name[len + usize::from(braces)..];
                }
                _ => out.push(b),
            }
        }
        Some(out)
    }

    /// What stands in an include as an address of this site. `None`: it is none, or one that depends on
    /// something. Dots are left to those who know the paths of the site.
    fn address(&self, raw: &[u8]) -> Option<String> {
        let is_bad = |b: &u8| *b <= b' ' || *b == 0x7f || matches!(b, b'$' | b'#' | b'\\');
        let scheme = raw.iter().position(|b| *b == b':').is_some_and(|at| raw[..at].iter().all(u8::is_ascii_alphanumeric));
        if raw.is_empty() || raw.iter().any(is_bad) || raw.starts_with(b"//") || raw.starts_with(b"?") || scheme {
            return None;
        }
        let mut address = if raw[0] == b'/' { String::new() } else { self.base.clone() };
        for &b in raw {
            match b.is_ascii() {
                true => address.push(char::from(b)),
                false => _ = write!(address, "%{b:02X}"),
            }
        }
        Some(address)
    }
}

/// How many bytes at the end of `text` may be the beginning of a command.
fn begun(text: &[u8]) -> usize {
    (1..OPEN.len()).rev().find(|n| text.ends_with(&OPEN[..*n])).unwrap_or(0)
}
