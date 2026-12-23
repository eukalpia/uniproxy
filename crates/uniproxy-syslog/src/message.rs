//! Reading a syslog message that somebody sent: `<PRI>`, then the header of RFC 5424 or of
//! RFC 3164 if there is one. What a header says is kept, so that a relayed line still names the
//! machine and the program it came from. Nothing here allocates or fails: a header that cannot be
//! read is a part of the text.

use std::borrow::Cow;

use crate::types::{Facility, Level};

/// A message as it came. An empty field: the message does not have it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Received<'a> {
    /// `<PRI>`
    pub priority: Option<(Facility, Level)>,
    pub time: ReceivedTime<'a>,
    pub host: &'a [u8],
    /// The program (`APP-NAME`).
    pub tag: &'a [u8],
    pub pid: &'a [u8],
    pub msgid: &'a [u8],
    /// Structured data, with its brackets.
    pub sd: &'a [u8],
    pub text: &'a [u8],
}

/// The time in the header, as it was written.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ReceivedTime<'a> {
    #[default]
    None,
    /// `-` of RFC 5424: the sender does not know it.
    Unknown,
    /// `2024-01-02T03:04:05.123456Z`: the first 19 characters are digits in their places.
    Iso(&'a [u8]),
    /// `Jan  2 03:04:05`
    Legacy(&'a [u8; 15]),
}

const MONTHS: [&[u8; 3]; 12] = [b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov", b"Dec"];

impl<'a> Received<'a> {
    /// The whole message as text, with nothing read from it (`option dont-parse-log`).
    pub fn unread(message: &'a [u8]) -> Received<'a> {
        Received { text: message, ..Received::default() }
    }

    pub fn parse(message: &'a [u8]) -> Received<'a> {
        let Some((priority, rest)) = priority(message) else { return Received::unread(message) };
        let bare = Received { priority: Some(priority), text: rest, ..Received::default() };
        let header = match rest.strip_prefix(b"1 ") {
            Some(rest) => rfc5424(rest),
            None => rfc3164(rest),
        };
        header.map_or(bare, |r| Received { priority: Some(priority), ..r })
    }

    /// What is written as its level: without a priority a message is a notice, as RFC 3164 has it
    /// (4.3.3).
    pub fn level(&self) -> Level {
        self.priority.map_or(Level::Notice, |(_, level)| level)
    }

    /// The month (1 to 12) of a legacy time.
    pub(crate) fn month(time: &[u8; 15]) -> u32 {
        MONTHS.iter().position(|m| time.starts_with(*m)).map_or(1, |i| i as u32 + 1)
    }
}

/// `option host`: what is done to the host name of a message, given who sent it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum HostPolicy {
    /// The sender's address takes its place.
    Replace,
    /// The sender's address stands where there is none.
    #[default]
    Fill,
    Keep,
    /// `name,address`
    Append,
}

impl HostPolicy {
    /// `sender` is empty when it has no address (a unix socket): the name stays then.
    pub fn apply<'a>(self, host: &'a [u8], sender: &'a str) -> Cow<'a, [u8]> {
        let sender = sender.as_bytes();
        match self {
            _ if sender.is_empty() => Cow::Borrowed(host),
            HostPolicy::Keep => Cow::Borrowed(host),
            HostPolicy::Fill if !host.is_empty() => Cow::Borrowed(host),
            HostPolicy::Append if !host.is_empty() => Cow::Owned([host, b",", sender].concat()),
            _ => Cow::Borrowed(sender),
        }
    }
}

fn priority(message: &[u8]) -> Option<((Facility, Level), &[u8])> {
    let rest = message.strip_prefix(b"<")?;
    let end = rest.iter().take(4).position(|b| *b == b'>')?;
    let digits = &rest[..end];
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let number = digits.iter().fold(0u16, |n, d| n * 10 + u16::from(d - b'0'));
    let facility = Facility::new(u8::try_from(number / 8).ok()?)?;
    Some(((facility, Level::from_number((number % 8) as u8)?), &rest[end + 1..]))
}

/// The next field and what follows the space after it. A field is not empty.
fn field(from: &[u8]) -> Option<(&[u8], &[u8])> {
    let end = from.iter().position(|b| *b == b' ').filter(|n| *n > 0)?;
    Some((&from[..end], &from[end + 1..]))
}

/// The same; `-` is a field without a value.
fn value(from: &[u8]) -> Option<(&[u8], &[u8])> {
    let (value, rest) = field(from)?;
    Some((if value == b"-" { b"" } else { value }, rest))
}

/// `TIME HOST TAG PID MSGID SD text`
fn rfc5424(from: &[u8]) -> Option<Received<'_>> {
    let (time, rest) = field(from)?;
    let time = match time {
        b"-" => ReceivedTime::Unknown,
        t if is_iso(t) => ReceivedTime::Iso(t),
        _ => return None,
    };
    let (host, rest) = value(rest)?;
    let (tag, rest) = value(rest)?;
    let (pid, rest) = value(rest)?;
    let (msgid, rest) = value(rest)?;
    let (sd, text) = structured_data(rest)?;
    Some(Received { priority: None, time, host, tag, pid, msgid, sd, text })
}

/// `2024-01-02T03:04:05`, then perhaps a fraction, then `Z` or `+01:00`.
fn is_iso(t: &[u8]) -> bool {
    if t.len() < 20 || !like(&t[..19], b"0000-00-00T00:00:00") {
        return false;
    }
    let mut zone = &t[19..];
    if let [b'.', rest @ ..] = zone {
        let digits = rest.iter().take_while(|b| b.is_ascii_digit()).count();
        zone = &rest[digits..];
        if digits == 0 {
            return false;
        }
    }
    zone == b"Z" || like(zone, b"+00:00") || like(zone, b"-00:00")
}

/// Whether `text` has a digit where `shape` has `0`, and the same byte elsewhere.
fn like(text: &[u8], shape: &[u8]) -> bool {
    text.len() == shape.len() && text.iter().zip(shape).all(|(t, s)| if *s == b'0' { t.is_ascii_digit() } else { t == s })
}

/// `-` or `[id name="value"][...]`, and what follows the space after it. A space inside brackets
/// is a part of the data; `\` takes the meaning from the byte after it.
fn structured_data(from: &[u8]) -> Option<(&[u8], &[u8])> {
    if let Some(rest) = from.strip_prefix(b"-") {
        return Some((b"", if rest.is_empty() { rest } else { rest.strip_prefix(b" ")? }));
    }
    let (mut inside, mut i) = (false, 0);
    while i < from.len() {
        match (from[i], inside) {
            (b'\\', true) => i += 1,
            (b']', true) => inside = false,
            (_, true) => {}
            (b'[', false) => inside = true,
            (b' ', false) if i > 0 => return Some((&from[..i], &from[i + 1..])),
            _ => return None,
        }
        i += 1;
    }
    // A message may end with its structured data.
    (!inside && i == from.len() && i > 0).then_some((from, b""))
}

/// `Jan  2 03:04:05 HOST TAG[PID]: text`; the tag may be absent, and so may the pid.
fn rfc3164(from: &[u8]) -> Option<Received<'_>> {
    let (time, rest) = from.split_first_chunk::<15>()?;
    let day_tens = time[4] == b' ' || time[4].is_ascii_digit();
    if !MONTHS.iter().any(|m| time.starts_with(*m)) || time[3] != b' ' || !day_tens || !like(&time[5..], b"0 00:00:00") {
        return None;
    }
    let (host, text) = field(rest.strip_prefix(b" ")?)?;
    let bare = Received { time: ReceivedTime::Legacy(time), host, text, ..Received::default() };
    let Some((head, rest)) = field(text) else { return Some(bare) };
    let Some(tag) = head.strip_suffix(b":").filter(|t| !t.is_empty()) else { return Some(bare) };
    let (tag, pid) = match tag.strip_suffix(b"]").and_then(|t| t.iter().position(|b| *b == b'[').map(|at| (&t[..at], &t[at + 1..]))) {
        Some((name, pid)) if !name.is_empty() => (name, pid),
        _ => (tag, &b""[..]),
    };
    Some(Received { tag, pid, text: rest, ..bare })
}
