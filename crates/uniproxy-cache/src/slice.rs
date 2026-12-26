//! A large file in pieces (`slice`): each is stored as an answer of its own, under the key of the whole and its
//! place in it. Who asks for a part of the file gets it from those that it lies in, and the server is only asked for
//! those that are missing.
//!
//! All pieces that go into one answer are of one version, by what the server says: its `ETag`, its `Last-Modified` and
//! the length of the whole. A server that names no version cannot be asked for pieces.

use std::rc::Rc;
use std::sync::Arc;

use uniproxy_io::file::File;

use crate::cache::{Cache, Lookup, Usable, find_usable};
use crate::disk::Stored;
use crate::flight::{Coming, Lead};
use crate::found::Found;
use crate::headers::{parse_u64, trim_ows};
use crate::old::{Body, Follows, Use};
use crate::policy::{Decision, RequestInfo};
use crate::shown::Shown;
use crate::view::{Header, ResponseView};
use crate::writer::{Refused, StoreTicket};

/// The piece that is asked for: from this byte on, so many at most.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Slice {
    pub first: u64,
    pub len: u64,
}

/// `bytes 0-9/100`: the first and the last one, and how many there are in all. `None` for all else, and for a
/// server that does not know the length.
fn content_range(headers: &[Header]) -> Option<(u64, u64, u64)> {
    let mut fields = headers.iter().filter(|h| h.name == b"content-range").map(|h| trim_ows(&h.value));
    let (Some(value), None) = (fields.next(), fields.next()) else { return None };
    let (unit, range) = value.split_at_checked(6)?;
    let mut parts = range.splitn(2, |b| *b == b'/');
    let (range, total) = (parts.next()?, parse_u64(parts.next()?)?);
    let mut ends = range.splitn(2, |b| *b == b'-');
    let (first, last) = (parse_u64(ends.next()?)?, parse_u64(ends.next()?)?);
    (unit.eq_ignore_ascii_case(b"bytes ") && first <= last && last < total).then_some((first, last, total))
}

/// Where the one part begins that is asked for. `None`: none, or several, or nobody can tell. (Of a file whose length
/// nobody knows, and whose end is asked for: the first piece tells the length.)
fn beginning(ranges: &[Vec<u8>]) -> Option<u64> {
    let [range] = ranges else { return None };
    let (unit, range) = trim_ows(range).split_at_checked(6)?;
    let mut ends = range.splitn(2, |b| *b == b'-').map(trim_ows);
    let (first, last) = (ends.next()?, ends.next()?);
    let (first, last) = match (first, last) {
        (b"", last) => (0, Some(parse_u64(last).filter(|n| *n > 0)?)),
        (first, b"") => (parse_u64(first)?, None),
        (first, last) => (parse_u64(first)?, Some(parse_u64(last)?)),
    };
    let is_sound = unit.eq_ignore_ascii_case(b"bytes=") && last.is_none_or(|last| first <= last);
    is_sound.then_some(first)
}

/// Whether the server says which version this is a piece of. (A weak tag alone does not tell that every byte is the
/// same.)
fn names_its_version(shown: &Shown) -> bool {
    shown.origin.etag.starts_with(b"\"") || !shown.origin.last_modified.is_empty()
}

impl Slice {
    /// How long the body of the answer has to be. `None`: it is not the piece that was asked for, or of no use as one.
    pub fn length_of(&self, answer: &Decision) -> Option<u64> {
        let (first, last, total) = content_range(&answer.shown.headers)?;
        let expected = self.first.saturating_add(self.len).min(total) - 1;
        let len = last - first + 1;
        let is_it = first == self.first && last == expected && answer.content_length.is_none_or(|told| told == len);
        (is_it && names_its_version(&answer.shown)).then_some(len)
    }
}

/// A stored piece, up to its body.
#[derive(Debug, Clone)]
pub struct Piece {
    shown: Arc<Shown>,
    pub first: u64,
    pub len: u64,
    /// The length of the whole file.
    pub total: u64,
}

impl Piece {
    fn of(shown: &Arc<Shown>) -> Option<Piece> {
        let (first, last, total) = content_range(&shown.headers).filter(|_| shown.status == 206)?;
        Some(Piece { shown: shown.clone(), first, len: last - first + 1, total })
    }

    /// What comes, if it is a piece.
    pub fn of_coming(coming: &Coming) -> Option<Piece> {
        Piece::of(&coming.shown)
    }

    /// Whether both are pieces of one version of the file.
    pub fn goes_with(&self, other: &Piece) -> bool {
        self.total == other.total && self.shown.origin == other.shown.origin
    }

    /// What the answer that begins with this piece says to the request that has the ticket `whole`, and which part of the
    /// file comes with it.
    pub fn answer(&self, whole: &StoreTicket, now: u64) -> Follows {
        let mut shown = Shown { status: 200, ..(*self.shown).clone() };
        shown.headers.retain(|h| h.name != b"content-range");
        let (head, part) = shown.cut(&whole.info, self.total, now);
        Follows { head, part: part.map(|(from, len)| (from, Some(len))) }
    }
}

/// A piece with its body, which is in memory or in a file.
#[derive(Debug, Clone)]
pub struct Whole {
    pub piece: Piece,
    body: Body,
}

impl Whole {
    /// The body without its first `skip` bytes, and no more than `most`.
    pub fn bytes(&self, skip: u64, most: u64) -> Bytes {
        let len = self.piece.len.saturating_sub(skip).min(most);
        match &self.body {
            Body::Memory(body) => Bytes { place: Place::Memory(body.clone()), from: skip, len },
            Body::File(stored) => Bytes { place: Place::File(stored.file.clone(), stored.clone()), from: stored.at + skip, len },
        }
    }
}

/// Where some bytes of a body are.
#[derive(Debug)]
pub struct Bytes {
    pub place: Place,
    pub from: u64,
    pub len: u64,
}

#[derive(Debug)]
pub enum Place {
    Memory(Rc<[u8]>),
    /// (The second one is to be kept until the last byte is gone, as in [`Served`](crate::Served).)
    File(Arc<File>, Arc<Stored>),
}

/// What there is of a piece.
#[derive(Debug)]
pub enum PieceLook {
    Here(Whole),
    OnDisk(Box<Found>),
    Miss(Box<StoreTicket>),
}

impl Found {
    /// The piece in `stored`, which is fresh.
    pub fn piece(self, stored: Arc<Stored>) -> Option<Whole> {
        let piece = Piece::of(&stored.shown)?;
        if let Some(asked) = &self.ticket().disk {
            asked.hit();
        }
        Some(Whole { piece, body: Body::File(stored) })
    }
}

impl StoreTicket {
    /// Which piece of the file the answer to the request begins in, if it is to be made of pieces: a part is asked for,
    /// and not several of them.
    pub fn first_piece(&self, now: u64) -> Option<u64> {
        let size = self.inner.borrow().cfg.slice?;
        let first = beginning(&self.info.range)?;
        let is_common = self.info.may_lookup && self.info.may_store && self.slice.is_none();
        (is_common && self.old.is_none() && !self.is_whole_only(now)).then_some(first / size)
    }

    /// Whether the beginning of the answer is here as a piece, though no part of it is asked for: then the rest may be as
    /// well.
    pub fn begins_in_pieces(&self, now: u64) -> bool {
        let is_whole = self.inner.borrow().cfg.slice.is_some() && self.info.may_lookup && self.info.may_store && !self.info.head && self.info.range.is_empty();
        is_whole && self.slice.is_none() && self.old.is_none() && !matches!(self.look_for_piece(0, now), PieceLook::Miss(_))
    }

    /// Whether the server has shown a moment ago that this is not to be had in pieces.
    fn is_whole_only(&self, now: u64) -> bool {
        self.inner.borrow().flights.as_ref().is_some_and(|flights| flights.is_unshared(&self.key(0), now))
    }

    /// For a while nobody asks for pieces of it.
    pub fn is_not_in_pieces(&self, now: u64) {
        if let Some(flights) = &self.inner.borrow().flights {
            flights.keep_apart(&self.key(0), now);
        }
    }

    pub fn piece_size(&self) -> u64 {
        self.inner.borrow().cfg.slice.unwrap_or(u64::MAX)
    }

    /// Looks for the piece `n` of the answer to this request.
    pub fn look_for_piece(&self, n: u64, now: u64) -> PieceLook {
        let len = self.piece_size();
        let slice = Slice { first: n.saturating_mul(len), len };
        let nothing: Vec<Vec<u8>> = Vec::new();
        let info = RequestInfo {
            primary: self.info.primary.part(&format!("{len} {n}")),
            if_none_match: nothing.clone(),
            if_modified_since: None,
            range: nothing,
            if_range: None,
            ..self.info.clone()
        };
        let mut inner = self.inner.borrow_mut();
        let usable = find_usable(&mut inner, &info, now);
        if let Usable::Now(id) = usable {
            let entry = inner.store.get(id);
            if let Some(piece) = Piece::of(&entry.shown) {
                return PieceLook::Here(Whole { piece, body: Body::Memory(entry.body.clone()) });
            }
        }
        drop(inner);
        match (Cache { inner: self.inner.clone() }).look_further(info.clone(), Some(slice), usable.old(), now) {
            Lookup::OnDisk(found) => PieceLook::OnDisk(found),
            Lookup::Miss(ticket) => PieceLook::Miss(ticket),
            // (That is said to nobody who may look for a piece.)
            _ => PieceLook::Miss(Box::new(StoreTicket { info, disk: None, old: None, origin: None, slice: Some(slice), ..self.clone() })),
        }
    }

    /// The range of bytes to ask the server for, if a piece is asked for.
    pub fn range(&self) -> Option<String> {
        self.slice.map(|Slice { first, len }| format!("bytes={first}-{}", first.saturating_add(len - 1)))
    }

    /// The old piece, if it may be given `how`.
    pub fn old_piece(&self, how: Option<Use>, now: u64) -> Option<Whole> {
        let old = self.old.as_ref().filter(|_| how.is_none_or(|how| self.old_is_good(how, now)))?;
        Some(Whole { piece: Piece::of(&old.shown)?, body: old.body.clone() })
    }

    /// Two pieces of one file were not of one version: all of them are fetched again.
    pub fn forget_all(&self, now: u64) {
        let inner = self.inner.borrow();
        let bucket = inner.bucket(&self.info.primary);
        inner.forgotten.forget(bucket);
        if let Some(disk) = &inner.disk {
            disk.forget(&self.info.primary);
        }
        drop(inner);
        self.is_not_in_pieces(now);
    }

    /// The server has not sent the piece that it was asked for. If that is the whole answer, it is stored as that.
    pub(crate) fn not_in_pieces(self, resp: &ResponseView<'_>, now: u64, lead: Lead) -> Refused {
        let whole = self.whole_again();
        // (All but this one are the same whatever part is asked for.)
        let writer = if resp.status == 416 { None } else { whole.clone().accept_head(resp, now).map(Box::new) };
        if resp.status == 200 {
            whole.is_not_in_pieces(now);
        }
        Refused { lead, lasts: false, whole: writer }
    }

    /// The ticket for the whole answer.
    fn whole_again(&self) -> StoreTicket {
        let info = RequestInfo { primary: self.info.primary.whole(), ..self.info.clone() };
        let disk = self.disk.as_ref().map(|asked| asked.about(&info.primary));
        StoreTicket { info, disk, old: None, slice: None, ..self.clone() }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_part_has_one_beginning() {
        let of = |ranges: &[&str]| beginning(&ranges.iter().map(|r| r.as_bytes().to_vec()).collect::<Vec<_>>());
        for (range, first) in [("bytes=0-", 0), ("bytes=5-9", 5), (" Bytes=7-7 ", 7), ("bytes=-500", 0), ("bytes= 5 - ", 5), ("bytes=18446744073709551615-", u64::MAX)] {
            assert_eq!(of(&[range]), Some(first), "{range}");
        }
        for bad in ["", "bytes", "bytes=", "bytes=-", "bytes=-0", "bytes=9-5", "bytes=1-2,5-6", "bytes=a-", "lines=1-2", "bytes 1-2", "bytes=+1-", "bytes=1-2-3", "bytes=18446744073709551616-"] {
            assert_eq!(of(&[bad]), None, "{bad}");
        }
        assert_eq!((of(&[]), of(&["bytes=0-", "bytes=0-"])), (None, None));
    }

    #[test]
    fn a_content_range_is_read_strictly() {
        let of = |values: &[&str]| content_range(&values.iter().map(|v| Header { name: b"content-range".to_vec(), value: v.as_bytes().to_vec() }).collect::<Vec<_>>());
        assert_eq!(of(&["bytes 0-9/100"]), Some((0, 9, 100)));
        assert_eq!(of(&["Bytes 99-99/100"]), Some((99, 99, 100)));
        for bad in ["bytes 0-9/*", "bytes */100", "bytes 9-0/100", "bytes 0-100/100", "items 0-9/100", "bytes 0-9", "0-9/100", "bytes=0-9/100", "bytes 0-9/100/100", "bytes  0-9/100", ""] {
            assert_eq!(of(&[bad]), None, "{bad}");
        }
        assert_eq!(of(&["bytes 0-9/100", "bytes 0-9/100"]), None);
        assert_eq!(of(&[]), None);
    }
}
