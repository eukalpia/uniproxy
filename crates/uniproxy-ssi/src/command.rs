//! One command: where it ends, and what it says.

use std::ops::Range;

use crate::{CLOSE, LONGEST, OPEN};

/// What stands at an [`OPEN`].
pub(crate) enum Found {
    /// A command of `len` bytes, and what is between its brackets.
    Whole { len: usize, inner: Range<usize> },
    /// It may become one when more comes.
    Open,
    /// It is text: too long, or another command begins in it.
    None,
}

/// Looks for the end of the command that `text` begins with. A `-->` between quotes does not count.
pub(crate) fn find(text: &[u8]) -> Found {
    let mut quote = None;
    let mut at = OPEN.len();
    while at < text.len() && at < LONGEST {
        let rest = &text[at..];
        match (quote, rest[0]) {
            // (So no byte is looked at twice, however many begin and never end.)
            (_, b'<') if rest.starts_with(OPEN) => return Found::None,
            (Some(_), b'\\') => at += 1,
            (Some(open), b) if b == open => quote = None,
            (None, b @ (b'"' | b'\'')) => quote = Some(b),
            (None, b'-') if at + CLOSE.len() <= LONGEST && rest.starts_with(CLOSE) => return Found::Whole { len: at + CLOSE.len(), inner: OPEN.len()..at },
            _ => {}
        }
        at += 1;
    }
    if at >= LONGEST { Found::None } else { Found::Open }
}

/// A command that says nothing we know.
#[derive(Debug)]
pub(crate) struct Wrong;

pub(crate) enum Command<'a> {
    /// The address, as it stands there.
    Include(Vec<u8>),
    Echo { var: String, encoding: Encoding, default: Vec<u8> },
    /// The value may have variables in it.
    Set { var: String, value: &'a [u8] },
    /// `config errmsg`
    Errors(Vec<u8>),
    If(&'a [u8]),
    Elif(&'a [u8]),
    Else,
    Endif,
}

#[derive(Clone, Copy)]
pub(crate) enum Encoding {
    /// For the text of a page, and for a quoted attribute.
    Entity,
    /// For a part of an address.
    Url,
    None,
}

impl Encoding {
    pub(crate) fn write(self, value: &[u8], out: &mut Vec<u8>) {
        for &b in value {
            match self {
                Encoding::Entity => match b {
                    b'<' => out.extend_from_slice(b"&lt;"),
                    b'>' => out.extend_from_slice(b"&gt;"),
                    b'&' => out.extend_from_slice(b"&amp;"),
                    b'"' => out.extend_from_slice(b"&quot;"),
                    b'\'' => out.extend_from_slice(b"&#39;"),
                    _ => out.push(b),
                },
                Encoding::Url if !(b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')) => {
                    const HEX: &[u8; 16] = b"0123456789ABCDEF";
                    out.extend_from_slice(&[b'%', HEX[usize::from(b >> 4)], HEX[usize::from(b & 15)]]);
                }
                Encoding::Url | Encoding::None => out.push(b),
            }
        }
    }
}

/// Whether `b` may be in the name of a variable.
pub(crate) fn is_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn name(raw: &[u8]) -> Result<String, Wrong> {
    let good = (1..=64).contains(&raw.len()) && raw.iter().all(|b| is_word(*b));
    good.then(|| String::from_utf8_lossy(raw).into_owned()).ok_or(Wrong)
}

/// `raw` without the escapes of its quotes.
fn plain(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut bytes = raw.iter();
    while let Some(&b) = bytes.next() {
        out.push(if b == b'\\' { bytes.next().copied().unwrap_or(b) } else { b });
    }
    out
}

/// The values of the parameters, in the order of `KNOWN`. Each at most once, and no other.
struct Parameters<'a, const N: usize>([Option<&'a [u8]>; N]);

impl<'a, const N: usize> Parameters<'a, N> {
    fn of(mut text: &'a [u8], known: [&str; N]) -> Result<Self, Wrong> {
        let mut found = [None; N];
        loop {
            text = text.trim_ascii_start();
            if text.is_empty() {
                return Ok(Parameters(found));
            }
            let len = text.iter().take_while(|b| b.is_ascii_lowercase()).count();
            let at = known.iter().position(|k| k.as_bytes() == &text[..len]).ok_or(Wrong)?;
            let rest = text[len..].trim_ascii_start().strip_prefix(b"=").ok_or(Wrong)?.trim_ascii_start();
            let quote = *rest.first().filter(|b| matches!(b, b'"' | b'\'')).ok_or(Wrong)?;
            let mut end = 1;
            while *rest.get(end).ok_or(Wrong)? != quote {
                end += if rest[end] == b'\\' { 2 } else { 1 };
            }
            if found[at].replace(&rest[1..end]).is_some() {
                return Err(Wrong);
            }
            text = &rest[end + 1..];
        }
    }
}

impl<'a> Command<'a> {
    pub(crate) fn parse(inner: &'a [u8]) -> Result<Command<'a>, Wrong> {
        let inner = inner.trim_ascii();
        let len = inner.iter().take_while(|b| b.is_ascii_lowercase()).count();
        let (command, rest) = inner.split_at(len);
        if rest.first().is_some_and(|b| !b.is_ascii_whitespace()) {
            return Err(Wrong);
        }
        match command {
            b"include" => {
                // (`wait` says that nothing else is made meanwhile, and nothing ever is.)
                let Parameters([virtually, file, _]) = Parameters::of(rest, ["virtual", "file", "wait"])?;
                match (virtually, file) {
                    (Some(address), None) | (None, Some(address)) => Ok(Command::Include(plain(address))),
                    _ => Err(Wrong),
                }
            }
            b"echo" => {
                let Parameters([var, encoding, default]) = Parameters::of(rest, ["var", "encoding", "default"])?;
                let encoding = match encoding {
                    None | Some(b"entity") => Encoding::Entity,
                    Some(b"url") => Encoding::Url,
                    Some(b"none") => Encoding::None,
                    Some(_) => return Err(Wrong),
                };
                Ok(Command::Echo { var: name(var.ok_or(Wrong)?)?, encoding, default: default.map_or_else(|| b"(none)".to_vec(), plain) })
            }
            b"set" => {
                let Parameters([var, value]) = Parameters::of(rest, ["var", "value"])?;
                Ok(Command::Set { var: name(var.ok_or(Wrong)?)?, value: value.ok_or(Wrong)? })
            }
            b"config" => {
                let Parameters([errors]) = Parameters::of(rest, ["errmsg"])?;
                Ok(Command::Errors(plain(errors.ok_or(Wrong)?)))
            }
            b"if" => Parameters::of(rest, ["expr"])?.0[0].map(Command::If).ok_or(Wrong),
            b"elif" => Parameters::of(rest, ["expr"])?.0[0].map(Command::Elif).ok_or(Wrong),
            b"else" if rest.is_empty() => Ok(Command::Else),
            b"endif" if rest.is_empty() => Ok(Command::Endif),
            _ => Err(Wrong),
        }
    }
}
