//! Cutting a TCP stream into syslog messages (RFC 6587). A frame starts with its length and a
//! space (octet counting), or it runs to the LF (non-transparent framing); a sender may use both
//! in one connection.

/// The longest message that is kept, in bytes.
pub const MAX_MESSAGE: usize = 16 << 10;

/// A stream that cannot be cut into messages: its connection must end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BadFrame;

/// The bytes of one connection that are not a whole message yet: at most [`MAX_MESSAGE`] of them,
/// and what came last.
#[derive(Debug, Default)]
pub struct Framer {
    lines_only: bool,
    buf: Vec<u8>,
    /// The first bytes of `buf`, that were looked through for an LF.
    searched: usize,
    /// Inside a line that was too long: the rest of it goes unseen, until the LF.
    skipping: bool,
}

enum Next {
    /// More bytes are needed.
    Partial,
    /// A message at these bytes of the buffer, and where the next one starts.
    Message(std::ops::Range<usize>, usize),
}

impl Framer {
    /// `lines_only`: every message runs to its LF, also one that starts with a number
    /// (`option assume-rfc6587-ntf`).
    pub fn new(lines_only: bool) -> Framer {
        Framer { lines_only, ..Framer::default() }
    }

    /// Takes in received bytes and hands out the messages that are whole now. A line that is
    /// longer than [`MAX_MESSAGE`] is cut there; a counted message of that length is an error.
    pub fn push(&mut self, bytes: &[u8], mut message: impl FnMut(&mut [u8])) -> Result<(), BadFrame> {
        self.buf.extend_from_slice(bytes);
        let mut at = 0;
        while at < self.buf.len() {
            match self.next(at)? {
                Next::Partial => break,
                Next::Message(place, next) => {
                    if !place.is_empty() {
                        message(&mut self.buf[place]);
                    }
                    at = next;
                    self.searched = 0;
                }
            }
        }
        self.buf.drain(..at);
        Ok(())
    }

    /// The connection has ended in good order: a last line without its LF is a message too.
    pub fn finish(mut self, message: impl FnOnce(&mut [u8])) {
        if self.skipping || self.buf.is_empty() {
            return;
        }
        // A count whose message is cut off by the end of the connection is not a line.
        if !self.lines_only && count_then_space(&self.buf) {
            return;
        }
        message(&mut self.buf);
    }

    fn next(&mut self, at: usize) -> Result<Next, BadFrame> {
        if !self.lines_only
            && !self.skipping
            && let Some(counted) = counted(&self.buf[at..])?
        {
            return Ok(match counted {
                Next::Partial => Next::Partial,
                Next::Message(place, next) => Next::Message(at + place.start..at + place.end, at + next),
            });
        }
        let rest = &self.buf[at..];
        let Some(end) = rest[self.searched..].iter().position(|b| *b == b'\n').map(|i| self.searched + i) else {
            self.searched = rest.len();
            if self.skipping {
                return Ok(Next::Message(at..at, self.buf.len()));
            }
            if rest.len() <= MAX_MESSAGE {
                return Ok(Next::Partial);
            }
            self.skipping = true;
            return Ok(Next::Message(at..at + MAX_MESSAGE, self.buf.len()));
        };
        let line = if std::mem::take(&mut self.skipping) { &[][..] } else { rest[..end].strip_suffix(b"\r").unwrap_or(&rest[..end]) };
        Ok(Next::Message(at..at + line.len().min(MAX_MESSAGE), at + end + 1))
    }
}

/// Most digits a length may have. More than that is a line, however it ends: a count that long
/// could not be read in any case, and the line rule keeps the buffer bounded.
const MAX_DIGITS: usize = 10;

/// Digits of a length at the start of `rest`; at most `MAX_DIGITS + 1` of them are looked at.
fn digits_at_start(rest: &[u8]) -> usize {
    rest.iter().take(MAX_DIGITS + 1).take_while(|b| b.is_ascii_digit()).count()
}

/// Whether `rest` starts with a length and its space: a counted message, whole or not.
fn count_then_space(rest: &[u8]) -> bool {
    let digits = digits_at_start(rest);
    (1..=MAX_DIGITS).contains(&digits) && rest.get(digits) == Some(&b' ')
}

/// A message with its length in front. `None`: these bytes do not start with a length, so they
/// are a line.
fn counted(rest: &[u8]) -> Result<Option<Next>, BadFrame> {
    let digits = digits_at_start(rest);
    if digits == 0 || digits > MAX_DIGITS {
        return Ok(None);
    }
    match rest.get(digits) {
        None => return Ok(Some(Next::Partial)),
        Some(b' ') => {}
        Some(_) => return Ok(None),
    }
    // At most ten digits: the sum fits in a u64, and anything above MAX_MESSAGE is an error.
    let length = rest[..digits].iter().fold(0u64, |n, d| n * 10 + u64::from(d - b'0'));
    if length == 0 || length > MAX_MESSAGE as u64 {
        return Err(BadFrame);
    }
    let start = digits + 1;
    let length = length as usize;
    Ok(Some(if rest.len() < start + length { Next::Partial } else { Next::Message(start..start + length, start + length) }))
}
