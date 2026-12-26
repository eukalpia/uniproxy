//! The shortest way of a file to a client: one that is in memory, for a request on which no rule has
//! anything to say. It needs no plan and no exchange, and its head is written once.

use std::cell::RefCell;
use std::rc::Rc;

use uniproxy_config::model::HeaderRules;
use uniproxy_h1::{BodyKind, Header, Response, Version};

use super::{Content, Entry, Reader};
use crate::exchange::Head;
use crate::fields::Room;
use crate::head::{date_now, response_head};
use crate::io::Idle;

/// An answer that is ready to be sent.
pub(crate) struct Quick {
    pub entry: Rc<Entry>,
    pub route: usize,
    /// The client connection ends afterwards.
    pub close: bool,
    pub idle: Idle<'static>,
}

/// The heads that an entry has been sent with, by whether they tell of HTTP/3. An entry belongs to
/// one route, whose `response_headers` are always the same.
#[derive(Default)]
pub(super) struct Heads([RefCell<Option<Ready>>; 2]);

struct Ready {
    bytes: Box<[u8]>,
    /// Where the date is, the one part that changes.
    date: usize,
}

impl Quick {
    /// Writes the head into `out`, which is empty.
    pub fn head(&self, rules: [&HeaderRules; 2], alt_svc: Option<&[u8]>, close: bool, out: &mut Vec<u8>) {
        let date = date_now();
        let ready = &self.entry.heads.0[usize::from(alt_svc.is_some())];
        if !close && let Some(ready) = &*ready.borrow() {
            out.extend_from_slice(&ready.bytes);
            out[ready.date..ready.date + date.len()].copy_from_slice(&date);
            return;
        }
        let whole = &self.entry.whole;
        let mut room = Room::new();
        let of_file = whole.headers.iter().map(|(n, v)| Header { name: n.as_bytes(), value: v.as_bytes() });
        let headers = room.hold(std::iter::once(Header { name: b"date", value: &date }).chain(of_file));
        let resp = Response { version: Version::Http11, status: whole.status, reason: b"OK", headers };
        let body = BodyKind::Length(whole.len);
        response_head(&Head { resp, rules, body, keep_length: None, close, upgrade: false, alt_svc, varies: false, goes_on: false }, out);
        // (Unless a rule has taken the date away, or has put one there.)
        if !close && let Some(at) = memchr::memmem::find(out, &date) {
            *ready.borrow_mut() = Some(Ready { bytes: out.as_slice().into(), date: at });
        }
    }

    pub fn body(&self) -> Reader {
        Reader::of(&self.entry, &self.entry.whole.content)
    }
}

impl Entry {
    pub fn is_in_memory(&self) -> bool {
        matches!(self.content, Content::Memory(_))
    }
}
