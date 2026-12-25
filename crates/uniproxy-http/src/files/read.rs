//! The body of an answer from the disk, read like that of a server.

use std::cell::{RefCell, RefMut};
use std::collections::VecDeque;
use std::io;
use std::pin::pin;
use std::rc::Rc;

use uniproxy_buf::Buf;
use uniproxy_files::Part;
use uniproxy_rt::AsyncStream;
use uniproxy_rt::file::Disk;

use super::shelf::{Content, Entry, Held, elsewhere};
use crate::io::{BodyError, Idle};

/// Sent in one go: long enough to be worth the call, and short enough that the others have their
/// turn soon.
const GO: u64 = 512 * 1024;

/// What is left of a body.
pub(crate) struct Reader {
    content: Content,
    /// The file that `content` was read from, if it is worth sending instead.
    open: Option<Rc<Held>>,
    pieces: RefCell<Pieces>,
}

/// Most bodies are one piece: that needs no memory of its own.
struct Pieces {
    first: Option<Piece>,
    rest: VecDeque<Piece>,
}

enum Piece {
    /// These bytes, from there on.
    Text { text: Vec<u8>, from: usize },
    /// So many bytes of the file, from there on.
    Stretch { at: u64, left: u64 },
}

impl Reader {
    /// `body` of a file.
    pub fn of(entry: &Entry, body: &uniproxy_files::Content) -> Reader {
        Reader { open: entry.open(), ..Reader::new(entry.content.clone(), body) }
    }

    /// `body` of `content`.
    pub fn new(content: Content, body: &uniproxy_files::Content) -> Reader {
        let stretch = |from: &u64, len: &u64| Piece::Stretch { at: *from, left: *len };
        let (first, rest) = match body {
            uniproxy_files::Content::Nothing => (None, VecDeque::new()),
            uniproxy_files::Content::Stretch { from, len } => (Some(stretch(from, len)), VecDeque::new()),
            uniproxy_files::Content::Parts(parts) => {
                let piece = |part: &Part| match part {
                    Part::Text(text) => Piece::Text { text: text.clone(), from: 0 },
                    Part::Stretch { from, len } => stretch(from, len),
                };
                (None, parts.iter().map(piece).collect())
            }
        };
        let pieces = Pieces { first, rest };
        Reader { content, open: None, pieces: RefCell::new(pieces) }
    }

    /// The first piece that is not done.
    fn first(&self) -> Option<RefMut<'_, Piece>> {
        let mut pieces = self.pieces.borrow_mut();
        while pieces.first.as_ref().is_none_or(Piece::is_done) {
            pieces.first = pieces.rest.pop_front();
            pieces.first.as_ref()?;
        }
        RefMut::filter_map(pieces, |pieces| pieces.first.as_mut()).ok()
    }

    /// All that is left, if it is one stretch of the file: where it begins, and its length.
    fn only(&self) -> Option<(u64, u64)> {
        let first = match self.first().as_deref() {
            Some(Piece::Stretch { at, left }) => (*at, *left),
            _ => return None,
        };
        self.pieces.borrow().rest.is_empty().then_some(first)
    }

    /// How many bytes are left.
    pub fn left(&self) -> u64 {
        let left = |piece: &Piece| match piece {
            Piece::Text { text, from } => (text.len() - from) as u64,
            Piece::Stretch { left, .. } => *left,
        };
        let pieces = self.pieces.borrow();
        pieces.first.iter().chain(&pieces.rest).map(left).sum()
    }

    /// All that is left, if it is in memory and in one place.
    pub fn in_memory(&self) -> Option<&[u8]> {
        let Content::Memory(bytes) = &self.content else { return None };
        self.only().map(|(at, left)| part_of(bytes, at, left))
    }

    /// Appends the next bytes to `buf`, which has room for some; 0 at the end.
    pub async fn recv(&self, mut buf: Buf) -> (io::Result<usize>, Buf) {
        let (file, at, left) = {
            let Some(mut first) = self.first() else { return (Ok(0), buf) };
            let here = match (&*first, &self.content) {
                (Piece::Text { text, from }, _) => Ok(&text[*from..]),
                (Piece::Stretch { at, left }, Content::Memory(bytes)) => Ok(part_of(bytes, *at, *left)),
                (Piece::Stretch { at, left }, Content::Disk(file)) => Err((file, *at, *left)),
            };
            match here {
                Ok(bytes) => {
                    let n = buf.append(bytes);
                    first.forward(n);
                    return (some(n), buf);
                }
                Err(on_disk) => on_disk,
            }
        };
        if at > 0 && !file.has_same_bytes() {
            return (Err(io::Error::other("the file has changed")), buf);
        }
        let room = buf.spare_mut();
        let most = usize::try_from(left).unwrap_or(usize::MAX).min(room.len());
        let got = match file.read_at(&mut room[..most], at, Disk::Never) {
            Ok(n) => {
                buf.commit(n);
                Ok(n)
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                let file = file.clone();
                let read = move || {
                    let mut bytes = vec![0; most];
                    let n = file.read_at(&mut bytes, at, Disk::Wait)?;
                    bytes.truncate(n);
                    Ok(bytes)
                };
                elsewhere(read).await.map(|bytes| buf.append(&bytes))
            }
            Err(e) => Err(e),
        };
        if let (Ok(n), Some(mut first)) = (&got, self.first()) {
            first.forward(*n);
        }
        (got.and_then(some), buf)
    }
}

/// Sends `parts` whole, one after the other.
pub(crate) async fn send_parts<T: AsyncStream>(to: &T, mut parts: [&[u8]; 2], idle: Idle<'_>) -> Result<(), BodyError> {
    while parts.iter().any(|p| !p.is_empty()) {
        let sent = idle.write(pin!(to.send_parts(parts))).await;
        let mut n = match sent.map_err(|_| BodyError::SinkTimeout)? {
            Ok(0) | Err(_) => return Err(BodyError::Sink),
            Ok(n) => n,
        };
        for part in &mut parts {
            let gone = n.min(part.len());
            *part = &part[gone..];
            n -= gone;
        }
    }
    Ok(())
}

/// Sends `head` and after it the rest of `body`, this from inside the kernel. False if that cannot
/// be done, or not to the end: what is left of both is to be sent in another way.
pub(crate) async fn send_file<T: AsyncStream>(to: &T, head: &mut &[u8], body: &Reader, idle: Idle<'_>) -> Result<bool, BodyError> {
    let (file, only) = match (&body.content, &body.open) {
        (Content::Disk(file), _) => (&**file, Ok(file)),
        (Content::Memory(_), Some(held)) => (&held.file, Err(held)),
        (Content::Memory(_), None) => return Ok(false),
    };
    // Up to here the file is in memory: the call that sends it must not wait for the disk.
    let mut there = 0;
    while let Some((at, left)) = body.only() {
        match only {
            // Its bytes are at hand as they were when their length was told. (That the kernel has
            // them as well was seen when the file was opened, less than a second ago.)
            Err(held) => {
                if !held.is_unchanged() {
                    return Ok(false);
                }
                there = at + left;
            }
            Ok(file) if at >= there => {
                // Half of one file and half of another is no answer, least of all under one ETag.
                if there > 0 && !file.has_same_bytes() {
                    return Err(BodyError::Source);
                }
                let most = left.min(GO);
                if !file.is_in_memory(at, most) {
                    let file = file.clone();
                    let fetched = idle.read(pin!(elsewhere(move || file.fetch(at, most)))).await;
                    fetched.map_err(|_| BodyError::Timeout)?.map_err(|_| BodyError::Source)?;
                }
                there = at + most;
            }
            Ok(_) => {}
        }
        let sent = idle.write(pin!(to.send_file(head, file, at, (there - at) as usize))).await;
        match sent.map_err(|_| BodyError::SinkTimeout)? {
            Ok(0) => return Err(BodyError::Source),
            Ok(n) => {
                let of_head = n.min(head.len());
                *head = &head[of_head..];
                body.first().iter_mut().for_each(|first| first.forward(n - of_head));
            }
            Err(e) if e.kind() == io::ErrorKind::Unsupported => return Ok(false),
            Err(_) => return Err(BodyError::Sink),
        }
    }
    Ok(head.is_empty() && body.first().is_none())
}

/// Sends what the client takes at once of `head` and of `body`, which is in memory, after it. True:
/// that was all. Without an answer from the system for some reason it is false as well.
pub(crate) fn send_now<T: AsyncStream>(to: &T, head: &mut &[u8], body: &Reader) -> io::Result<bool> {
    let Some((at, left)) = body.only() else { return Ok(false) };
    let sent = match &body.open {
        Some(held) if held.is_unchanged() => to.send_file_now(head, &held.file, at, left as usize),
        _ => to.send_parts_now([head, body.in_memory().unwrap_or_default()]),
    };
    let n = match sent {
        None => return Ok(false),
        Some(Err(e)) if e.kind() == io::ErrorKind::Unsupported => return Ok(false),
        Some(sent) => some(sent?)?,
    };
    let of_head = n.min(head.len());
    *head = &head[of_head..];
    body.first().iter_mut().for_each(|first| first.forward(n - of_head));
    Ok(head.is_empty() && body.first().is_none())
}

/// A file that ends before the length that was told is broken, not over.
fn some(n: usize) -> io::Result<usize> {
    if n == 0 { Err(io::ErrorKind::UnexpectedEof.into()) } else { Ok(n) }
}

fn part_of(bytes: &[u8], at: u64, left: u64) -> &[u8] {
    let (at, left) = (usize::try_from(at).ok(), usize::try_from(left).ok());
    at.zip(left).and_then(|(at, left)| bytes.get(at..at.checked_add(left)?)).unwrap_or(&[])
}

impl Piece {
    fn is_done(&self) -> bool {
        match self {
            Piece::Text { text, from } => *from == text.len(),
            Piece::Stretch { left, .. } => *left == 0,
        }
    }

    fn forward(&mut self, n: usize) {
        match self {
            Piece::Text { from, .. } => *from += n,
            Piece::Stretch { at, left } => (*at, *left) = (*at + n as u64, left.saturating_sub(n as u64)),
        }
    }
}
