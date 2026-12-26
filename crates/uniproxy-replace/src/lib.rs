//! Puts texts in the place of others in a body that comes in pieces, without any I/O.
//!
//! All strings are looked for in one pass. The first one in the body counts, and of those that begin at the
//! same place the longest; what was put in is not looked at again. One that is not to be changed any more is as if
//! nobody had asked for it. So the result does not depend on how the body is cut into pieces. Of what has come only the end is kept, and only as long as it may be the beginning of a
//! string: a server that sends a page in parts is not held up.
//!
//! What comes out may be much larger than what goes in, so it is given in measured parts
//! ([`Replacer::pull`]).

#![forbid(unsafe_code)]

use std::fmt;
use std::sync::Arc;

use aho_corasick::{AhoCorasick, AhoCorasickKind, Input, MatchKind};

/// The most strings at once, and the longest one in bytes: as much of a body may have to wait.
pub const MOST_STRINGS: usize = 100;
pub const LONGEST: usize = 1024;

/// With more bytes of strings than this the search takes less memory for more time.
const FAST: usize = 4096;

/// Why strings cannot be looked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// There are none, or more than [`MOST_STRINGS`].
    Count(usize),
    /// The string with this index is empty or longer than [`LONGEST`].
    Length(usize),
    /// The string with this index is there twice.
    Twice(usize),
    Search(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Count(n) => write!(f, "{n} strings: there must be 1 to {MOST_STRINGS}"),
            Error::Length(i) => write!(f, "string {} must have 1 to {LONGEST} bytes", i + 1),
            Error::Twice(i) => write!(f, "string {} is there twice", i + 1),
            Error::Search(e) => f.write_str(e),
        }
    }
}

impl std::error::Error for Error {}

/// The strings that are looked for. Made once, and shared by all bodies.
#[derive(Debug)]
pub struct Strings {
    search: AhoCorasick,
    ignore_case: bool,
    /// As they were given, but in lower case if that does not matter; and for each whether another one may begin
    /// in it.
    all: Vec<(Vec<u8>, bool)>,
    /// In order, and in lower case if that does not matter: to see how a string may go on.
    sorted: Vec<Vec<u8>>,
    /// The bytes that they begin with.
    first: [bool; 256],
    longest: usize,
}

impl Strings {
    /// `ignore_case`: `A` to `Z` are the same as `a` to `z`.
    pub fn new<S: AsRef<[u8]>>(strings: &[S], ignore_case: bool) -> Result<Strings, Error> {
        if strings.is_empty() || strings.len() > MOST_STRINGS {
            return Err(Error::Count(strings.len()));
        }
        let mut sorted = Vec::with_capacity(strings.len());
        for (i, s) in strings.iter().enumerate() {
            let mut s = s.as_ref().to_vec();
            if s.is_empty() || s.len() > LONGEST {
                return Err(Error::Length(i));
            }
            if ignore_case {
                s.make_ascii_lowercase();
            }
            if sorted.contains(&s) {
                return Err(Error::Twice(i));
            }
            sorted.push(s);
        }
        let mut first = [false; 256];
        for s in &sorted {
            first[usize::from(s[0])] = true;
        }
        let bytes: usize = sorted.iter().map(Vec::len).sum();
        let kind = if bytes <= FAST { AhoCorasickKind::DFA } else { AhoCorasickKind::ContiguousNFA };
        let all = sorted.iter().map(|s| (s.clone(), holds_another(s, &sorted, &first))).collect();
        Strings::build(all, ignore_case, kind)
    }

    fn build(all: Vec<(Vec<u8>, bool)>, ignore_case: bool, kind: AhoCorasickKind) -> Result<Strings, Error> {
        let mut sorted: Vec<Vec<u8>> = all.iter().map(|(s, _)| s.clone()).collect();
        let search = AhoCorasick::builder()
            .match_kind(MatchKind::LeftmostLongest)
            .ascii_case_insensitive(ignore_case)
            .kind(Some(kind))
            .build(&sorted)
            .map_err(|e| Error::Search(e.to_string()))?;
        let mut first = [false; 256];
        for s in &sorted {
            first[usize::from(s[0])] = true;
        }
        let longest = sorted.iter().map(Vec::len).max().unwrap_or(0);
        sorted.sort_unstable();
        Ok(Strings { search, ignore_case, all, sorted, first, longest })
    }

    /// Those of them that `stay`, for the rest of one body.
    fn only(&self, stay: impl Fn(usize) -> bool) -> Result<Strings, Error> {
        let all = self.all.iter().enumerate().filter(|(i, _)| stay(*i)).map(|(_, s)| s.clone()).collect();
        // (This is ready sooner than the other kind.)
        Strings::build(all, self.ignore_case, AhoCorasickKind::ContiguousNFA)
    }

    /// None at all: every body stays as it is, but for what is put [around](Replacer::around) it.
    pub fn none() -> Strings {
        let search = AhoCorasick::builder().match_kind(MatchKind::LeftmostLongest).build::<_, &[u8]>([]).expect("no string is none too many");
        Strings { search, ignore_case: false, all: Vec::new(), sorted: Vec::new(), first: [false; 256], longest: 0 }
    }

    /// Where the first part at the end of `text` is that may become a string when more comes.
    fn begun(&self, text: &[u8]) -> Option<usize> {
        let from = text.len().saturating_sub(self.longest.saturating_sub(1));
        let mut end = text[from..].to_vec();
        if self.ignore_case {
            end.make_ascii_lowercase();
        }
        let goes_on = |part: &[u8]| {
            let at = self.sorted.partition_point(|s| s.as_slice() < part);
            self.sorted[at..].iter().take_while(|s| s.starts_with(part)).any(|s| s.len() > part.len())
        };
        (0..end.len()).find(|&i| self.first[usize::from(end[i])] && goes_on(&end[i..])).map(|i| from + i)
    }
}

/// Whether one of the others may begin where `s` stands: at its beginning, if it is shorter, or within it.
/// `first`: the bytes that they begin with.
fn holds_another(s: &[u8], others: &[Vec<u8>], first: &[bool; 256]) -> bool {
    (0..s.len()).filter(|&at| first[usize::from(s[at])]).any(|at| {
        let rest = &s[at..];
        others.iter().any(|other| other != s && (rest.starts_with(other) || (at > 0 && other.starts_with(rest))))
    })
}

/// What a string becomes.
#[derive(Debug, Clone, Default)]
pub struct Change {
    /// `None`: nothing else. It is not looked for.
    pub to: Option<Arc<[u8]>>,
    /// Only the first time. After that it is not looked for.
    pub once: bool,
}

/// The work on one body.
#[derive(Debug)]
pub struct Replacer {
    strings: Arc<Strings>,
    /// For each of the strings, in their order.
    changes: Vec<Change>,
    /// What has come, and how much of it is done with.
    text: Vec<u8>,
    done: usize,
    /// Where the first string may begin that is not here to its end.
    begun: Option<usize>,
    /// Some string is still to be changed.
    at_work: bool,
    /// What the body begins and ends with, until that is out.
    before: Option<Arc<[u8]>>,
    after: Option<Arc<[u8]>>,
}

impl Replacer {
    /// `changes`: for each of `strings`, in their order. Those that are missing leave theirs as it is.
    pub fn new(strings: Arc<Strings>, mut changes: Vec<Change>) -> Replacer {
        changes.resize(strings.search.patterns_len(), Change::default());
        let at_work = changes.iter().any(|c| c.to.is_some());
        Replacer { strings, changes, text: Vec::new(), done: 0, begun: None, at_work, before: None, after: None }
    }

    /// The body begins with `before` and ends with `after`. No string is looked for in them.
    pub fn around(self, before: Option<Arc<[u8]>>, after: Option<Arc<[u8]>>) -> Replacer {
        Replacer { before, after, ..self }
    }

    /// Takes the next piece of the body. All of it is kept until it is [pulled](Self::pull).
    pub fn push(&mut self, piece: &[u8]) {
        self.text.drain(..self.done);
        self.done = 0;
        self.text.extend_from_slice(piece);
        self.begun = self.strings.begun(&self.text);
    }

    /// Appends to `out` what has become of the body, and stops soon after `enough` bytes: `true` then, and there
    /// is more to come. Else all that can be said is said, and the next piece is wanted. `last`: there is none.
    pub fn pull(&mut self, out: &mut Vec<u8>, enough: usize, last: bool) -> bool {
        let had = out.len();
        if let Some(before) = self.before.take() {
            out.extend_from_slice(&before);
        }
        while self.done < self.text.len() {
            if out.len() - had >= enough {
                return true;
            }
            if self.begun.is_some_and(|at| at < self.done) {
                self.begun = self.strings.begun(&self.text[self.done..]).map(|at| self.done + at);
            }
            let open = self.begun.filter(|_| self.at_work && !last);
            let found = match self.at_work {
                true => self.strings.search.find(Input::new(&self.text).range(self.done..)),
                false => None,
            };
            // One that begins behind an open one, or with it, may be a part of that.
            let Some(m) = found.filter(|m| open.is_none_or(|open| m.start() < open)) else {
                let end = open.unwrap_or(self.text.len());
                out.extend_from_slice(&self.text[self.done..end]);
                self.done = end;
                // (Nothing is open at the end of the last piece.)
                break;
            };
            let which = m.pattern().as_usize();
            if self.changes[which].to.is_none() && self.strings.all[which].1 && self.forget_the_spent() {
                // (Another string may lie there.)
                continue;
            }
            let change = &mut self.changes[which];
            out.extend_from_slice(&self.text[self.done..m.start()]);
            self.done = m.end();
            match &change.to {
                Some(to) => out.extend_from_slice(to),
                None => out.extend_from_slice(&self.text[m.range()]),
            }
            if change.once && change.to.take().is_some() {
                self.at_work = self.changes.iter().any(|c| c.to.is_some());
            }
        }
        if last && let Some(after) = self.after.take() {
            out.extend_from_slice(&after);
        }
        false
    }

    /// From now on only the strings are looked for that are still to be changed. That takes a while, so it is not done
    /// before one of the others is in the way: once for each string at most. `false`: it cannot be done.
    fn forget_the_spent(&mut self) -> bool {
        let Ok(strings) = self.strings.only(|i| self.changes[i].to.is_some()) else { return false };
        self.strings = Arc::new(strings);
        self.changes.retain(|c| c.to.is_some());
        self.begun = self.strings.begun(&self.text[self.done..]).map(|at| self.done + at);
        true
    }

    /// How much of the body waits here.
    pub fn waiting(&self) -> usize {
        self.text.len() - self.done
    }
}
