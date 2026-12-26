//! What is known of a stored answer, wherever its body is, and what a client gets of it: all, a part, or only
//! that its own copy is still good. And how long it is of use.

use uniproxy_files::{Wanted, wanted};

use crate::date::parse_http_date;
use crate::headers::{etag_weak_eq, split_list, trim_ows};
use crate::policy::{self, RequestInfo};
use crate::view::{CachedResponse, Header};

/// What the server calls the version of a resource that it has sent, byte for byte; empty: it has not said it.
/// (What the client is told may be something else, for its copy may be a compressed one.)
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Validators {
    pub etag: Vec<u8>,
    pub last_modified: Vec<u8>,
}

impl Validators {
    /// Those among the fields of an answer.
    pub(crate) fn of<'a>(fields: impl Iterator<Item = (&'a [u8], &'a [u8])>) -> Validators {
        let mut found = Validators::default();
        for (name, value) in fields {
            if found.etag.is_empty() && name.eq_ignore_ascii_case(b"etag") {
                found.etag = trim_ows(value).to_vec();
            } else if found.last_modified.is_empty() && name.eq_ignore_ascii_case(b"last-modified") {
                found.last_modified = trim_ows(value).to_vec();
            }
        }
        found
    }

    /// Whether the server can be asked if this version is still the one.
    pub fn is_any(&self) -> bool {
        !self.etag.is_empty() || !self.last_modified.is_empty()
    }
}

/// Up to which age an answer is of use for what, in seconds. Each is at least as long as `fresh`, and none is
/// longer than `kept`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Life {
    pub fresh: u64,
    /// It is given at once, while the server is asked for a new one.
    pub updating: u64,
    /// It is given when the server has no answer.
    pub error: u64,
    /// It is there, if only to be renewed.
    pub kept: u64,
}

impl Life {
    /// Of an answer that is of no use after `fresh`.
    pub fn of(fresh: u64) -> Life {
        Life { fresh, updating: fresh, error: fresh, kept: fresh }
    }

    pub(crate) fn is_sound(&self) -> bool {
        self.fresh <= self.updating.min(self.error) && self.updating.max(self.error) <= self.kept
    }

    /// No longer than up to the age `most`.
    pub(crate) fn within(self, most: u64) -> Life {
        let Life { fresh, updating, error, kept } = self;
        Life { fresh: fresh.min(most), updating: updating.min(most), error: error.min(most), kept: kept.min(most) }
    }
}

/// What a stored answer says of itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Shown {
    pub status: u16,
    pub headers: Vec<Header>,
    /// As the client knows them.
    pub etag: Option<Vec<u8>>,
    pub last_modified: Option<u64>,
    pub origin: Validators,
    pub life: Life,
    /// How old it was when it came, and when that was (UNIX seconds).
    pub initial_age: u64,
    pub response_time: u64,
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

pub(crate) fn field(name: &str, value: String) -> Header {
    Header { name: name.as_bytes().to_vec(), value: value.into_bytes() }
}

impl Shown {
    pub fn age(&self, now: u64) -> u64 {
        policy::current_age(self.initial_age, self.response_time, now)
    }

    pub fn is_fresh(&self, now: u64) -> bool {
        self.age(now) < self.life.fresh
    }

    /// Whether the copy that the client has is this one. RFC 9110 section 13.1: If-None-Match wins
    /// over If-Modified-Since when present.
    pub fn is_current(&self, info: &RequestInfo) -> bool {
        // (Conditions are for an answer that is good: RFC 9110 13.2.1.)
        if self.status != 200 {
            return false;
        }
        let etag = self.etag.as_deref();
        if !info.if_none_match.is_empty() {
            let is_this = |item: &[u8]| item == b"*" || etag.is_some_and(|tag| etag_weak_eq(item, tag));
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
        match (self.etag.as_deref(), self.last_modified) {
            // A weak tag does not tell that every byte is the same.
            (Some(tag), _) if is_tag => tag == given && tag.starts_with(b"\""),
            (_, Some(modified)) if !is_tag => parse_http_date(given) == Some(modified),
            _ => false,
        }
    }

    /// Which bytes of a body of `len` the request asks for.
    pub fn wanted(&self, info: &RequestInfo, len: u64) -> Wanted {
        let is_for_part = self.status == 200 && !info.range.is_empty() && info.if_range.as_ref().is_none_or(|given| self.fits(given));
        if is_for_part { wanted(info.range.iter().map(Vec::as_slice), len) } else { Wanted::Whole }
    }

    fn answer(&self, status: u16, own: Vec<Header>, keeps: impl Fn(&Header) -> bool, now: u64) -> CachedResponse {
        let age = policy::served_age(self.initial_age, self.response_time, now);
        let mut headers: Vec<Header> = self.headers.iter().filter(|h| keeps(h)).cloned().collect();
        headers.extend(own);
        headers.push(field("age", age.to_string()));
        CachedResponse { status, headers, body: None, age }
    }

    /// The whole answer, but for its body of `len` bytes. `None`: nobody knows yet how long that will be.
    pub fn whole(&self, len: Option<u64>, now: u64) -> CachedResponse {
        // (A 204 has no body, and must not speak of one: RFC 9110 8.6.)
        let length = len.filter(|_| self.status != 204).map(|len| field("content-length", len.to_string()));
        self.answer(self.status, length.into_iter().collect(), |_| true, now)
    }

    pub fn not_modified(&self, now: u64) -> CachedResponse {
        self.answer(304, Vec::new(), |h| NOT_MODIFIED_FIELDS.contains(&h.name.as_slice()), now)
    }

    /// One part of a body of `len` bytes.
    pub fn part(&self, (first, last): (u64, u64), len: u64, now: u64) -> CachedResponse {
        let own = vec![field("content-range", format!("bytes {first}-{last}/{len}")), field("content-length", (last - first + 1).to_string())];
        self.answer(206, own, |h| h.name != b"content-range", now)
    }

    /// There is no such part.
    pub fn no_part(&self, len: u64, now: u64) -> CachedResponse {
        let own = vec![field("content-range", format!("bytes */{len}")), field("content-length", "0".to_owned())];
        self.answer(416, own, |h| NOT_MODIFIED_FIELDS.contains(&h.name.as_slice()), now)
    }

    /// The whole answer as [`whole`](Self::whole) gives it, for a client that may ask for parts of it the next
    /// time.
    fn whole_of_parts(&self, len: u64, now: u64) -> CachedResponse {
        let mut head = self.whole(Some(len), now);
        if self.status == 200 && !head.headers.iter().any(|h| h.name == b"accept-ranges") {
            head.headers.push(field("accept-ranges", "bytes".to_owned()));
        }
        head
    }

    /// The answer to a request, and where in a body of `len` bytes that begins what comes with it, and how much
    /// that is.
    pub fn cut(&self, info: &RequestInfo, len: u64, now: u64) -> (CachedResponse, Option<(u64, u64)>) {
        if self.is_current(info) {
            return (self.not_modified(now), None);
        }
        let (head, part) = match self.wanted(info, len) {
            Wanted::Unsatisfiable => return (self.no_part(len, now), None),
            // (Several parts at once are rare, and a client that asks for them takes the whole as well.)
            Wanted::Ranges(parts) if parts.len() == 1 => (self.part(parts[0], len, now), (parts[0].0, parts[0].1 - parts[0].0 + 1)),
            Wanted::Whole | Wanted::Ranges(_) => (self.whole_of_parts(len, now), (0, len)),
        };
        (head, Some(part).filter(|(_, n)| *n > 0 && !info.head))
    }
}
