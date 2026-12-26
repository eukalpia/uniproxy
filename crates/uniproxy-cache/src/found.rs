//! From a stored answer to what the client gets: whole, a part of it, or only that its own copy is
//! still good. The same for what is in memory and on the disk; parts are cut of files alone.

use std::rc::Rc;
use std::sync::Arc;

use uniproxy_files::{Wanted, wanted};
use uniproxy_io::file::File;

use crate::date::parse_http_date;
use crate::disk::{Candidate, Question, Stored};
use crate::headers::{etag_weak_eq, is, split_list, trim_ows};
use crate::policy::{self, RequestInfo};
use crate::store::Entry;
use crate::view::{CachedResponse, Header, RequestView};
use crate::writer::StoreTicket;

/// What a stored answer says of itself.
pub(crate) struct Copied<'a> {
    headers: &'a [Header],
    etag: Option<&'a [u8]>,
    last_modified: Option<u64>,
    initial_age: u64,
    response_time: u64,
}

/// Fields a 304 must carry (RFC 9111 section 4.3.4), plus Age.
const NOT_MODIFIED_FIELDS: [&[u8]; 7] = [
    b"cache-control",
    b"content-location",
    b"date",
    b"etag",
    b"expires",
    b"last-modified",
    b"vary",
];

fn field(name: &str, value: String) -> Header {
    Header { name: name.as_bytes().to_vec(), value: value.into_bytes() }
}

impl<'a> Copied<'a> {
    pub fn of_entry(entry: &'a Entry) -> Copied<'a> {
        let Entry { headers, etag, last_modified, initial_age, response_time, .. } = entry;
        Copied { headers, etag: etag.as_deref(), last_modified: *last_modified, initial_age: *initial_age, response_time: *response_time }
    }

    fn of_file(stored: &'a Stored) -> Copied<'a> {
        let head = &stored.head;
        Copied {
            headers: &head.headers,
            etag: stored.etag.as_deref(),
            last_modified: stored.last_modified,
            initial_age: head.initial_age,
            response_time: head.response_time,
        }
    }

    /// Whether the copy that the client has is this one. RFC 9110 section 13.1: If-None-Match wins
    /// over If-Modified-Since when present.
    pub fn is_current(&self, info: &RequestInfo) -> bool {
        if !info.if_none_match.is_empty() {
            let is_this = |item: &[u8]| item == b"*" || self.etag.is_some_and(|tag| etag_weak_eq(item, tag));
            return info.if_none_match.iter().any(|line| split_list(line).into_iter().any(is_this));
        }
        match (info.if_modified_since, self.last_modified) {
            (Some(since), Some(modified)) => modified <= since,
            _ => false,
        }
    }

    /// Whether a part of this one fits to the part that the client has (RFC 9110 13.1.5).
    fn fits(&self, if_range: &[u8]) -> bool {
        let given = trim_ows(if_range);
        let is_tag = given.starts_with(b"\"") || given.starts_with(b"W/");
        match (self.etag, self.last_modified) {
            // A weak tag does not tell that every byte is the same.
            (Some(tag), _) if is_tag => tag == given && tag.starts_with(b"\""),
            (_, Some(modified)) if !is_tag => parse_http_date(given) == Some(modified),
            _ => false,
        }
    }

    fn answer(&self, status: u16, own: Vec<Header>, keeps: impl Fn(&Header) -> bool, now: u64) -> CachedResponse {
        let age = policy::served_age(self.initial_age, self.response_time, now);
        let mut headers: Vec<Header> = self.headers.iter().filter(|h| keeps(h)).cloned().collect();
        headers.extend(own);
        headers.push(field("age", age.to_string()));
        CachedResponse { status, headers, body: None, age }
    }

    /// The whole answer, but for its body of `len` bytes.
    pub fn whole(&self, len: u64, now: u64) -> CachedResponse {
        self.answer(200, vec![field("content-length", len.to_string())], |_| true, now)
    }

    pub fn not_modified(&self, now: u64) -> CachedResponse {
        self.answer(304, Vec::new(), |h| NOT_MODIFIED_FIELDS.contains(&h.name.as_slice()), now)
    }

    /// One part of a body of `len` bytes.
    fn part(&self, (first, last): (u64, u64), len: u64, now: u64) -> CachedResponse {
        let own = vec![field("content-range", format!("bytes {first}-{last}/{len}")), field("content-length", (last - first + 1).to_string())];
        self.answer(206, own, |h| h.name != b"content-range", now)
    }

    /// There is no such part.
    fn no_part(&self, len: u64, now: u64) -> CachedResponse {
        let own = vec![field("content-range", format!("bytes */{len}")), field("content-length", "0".to_owned())];
        self.answer(416, own, |h| NOT_MODIFIED_FIELDS.contains(&h.name.as_slice()), now)
    }
}

/// A file on the disk that may answer the request. It has to be read first, for which one may have to
/// wait: [`question`](Self::question) says what. Then it is [`served`](Self::served), or, if there was
/// nothing good, the request has [`missed`](Self::missed) after all.
#[derive(Debug)]
pub struct Found {
    ticket: StoreTicket,
    candidate: Candidate,
    may_store: bool,
    range: Vec<Vec<u8>>,
    if_range: Option<Vec<u8>>,
}

/// An answer from the disk.
#[derive(Debug)]
pub struct Served {
    /// Its `body` is there if the answer came to the memory now.
    pub head: CachedResponse,
    /// Where the body is otherwise: these bytes of the file. `None`: there is none to send.
    pub file: Option<(Arc<File>, u64, u64)>,
}

/// Answers up to this size are read whole and kept in memory from then on, if it takes them. Reading
/// larger ones would hold up their first byte.
pub(crate) const SMALL: u64 = 1024 * 1024;

impl Found {
    pub(crate) fn new(ticket: StoreTicket, candidate: Candidate, may_store: bool, req: &RequestView<'_>) -> Found {
        let of = |name: &'static str| req.headers.iter().filter(move |(n, _)| is(n, name)).map(|(_, value)| value.to_vec());
        let range = if ticket.info.head { Vec::new() } else { of("range").collect() };
        let mut conditions = of("if-range");
        let if_range = conditions.next();
        // More than one says nothing: then the client gets all.
        let range = if conditions.next().is_some() { Vec::new() } else { range };
        Found { ticket, candidate, may_store, range, if_range }
    }

    /// It is open already, for somebody else.
    pub fn open(&self) -> Option<Arc<Stored>> {
        self.candidate.open.clone()
    }

    /// What has to be read. It may go to another thread.
    pub fn question(&self, now: u64) -> Option<Question> {
        let largest = self.ticket.inner.borrow().cfg.max_object_size as u64;
        // (Nobody needs the body for a HEAD.)
        let small = if self.ticket.info.head { 0 } else { SMALL.min(largest) };
        self.ticket.disk.as_ref().map(|disk| disk.question(&self.candidate, &self.ticket.info, small, now))
    }

    /// The disk has not answered in time.
    pub fn is_late(&self) {
        if let Some(asked) = &self.ticket.disk {
            asked.disk.is_slow();
        }
    }

    /// There was no such file, or it was no good.
    pub fn missed(self) -> Option<StoreTicket> {
        if let Some(asked) = &self.ticket.disk {
            asked.missed();
        }
        self.may_store.then_some(self.ticket)
    }

    /// The answer in `stored`. A small one is in memory from now on.
    pub fn served(self, stored: &Stored, now: u64) -> Served {
        let Found { ticket, range, if_range, .. } = self;
        if let Some(asked) = &ticket.disk {
            asked.hit();
        }
        let (copy, len) = (Copied::of_file(stored), stored.head.len);
        if copy.is_current(&ticket.info) {
            return Served { head: copy.not_modified(now), file: None };
        }
        let is_for_part = !range.is_empty() && if_range.is_none_or(|given| copy.fits(&given));
        let asks = if is_for_part { wanted(range.iter().map(Vec::as_slice), len) } else { Wanted::Whole };
        let head_only = ticket.info.head;
        match asks {
            Wanted::Unsatisfiable => Served { head: copy.no_part(len, now), file: None },
            // (Several parts at once are rare, and a client that asks for them takes the whole as well.)
            Wanted::Ranges(parts) if parts.len() == 1 => {
                let (first, last) = parts[0];
                Served { head: copy.part((first, last), len, now), file: Some((stored.file.clone(), stored.at + first, last - first + 1)) }
            }
            Wanted::Whole | Wanted::Ranges(_) => {
                let mut head = copy.whole(len, now);
                if !head.headers.iter().any(|h| h.name == b"accept-ranges") {
                    head.headers.push(field("accept-ranges", "bytes".to_owned()));
                }
                let body: Option<Rc<[u8]>> = if head_only { None } else { ticket.keep(stored, now) };
                let file = (body.is_none() && !head_only && len > 0).then(|| (stored.file.clone(), stored.at, len));
                Served { head: CachedResponse { body, ..head }, file }
            }
        }
    }
}
