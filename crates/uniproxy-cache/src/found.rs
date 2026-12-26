//! A file on the disk that may answer the request. It has to be read first, for which one may have to wait.

use std::sync::Arc;

use crate::disk::{Candidate, Question, Stored};
use crate::old::{Body, Old, Served};
use crate::view::CachedResponse;
use crate::writer::StoreTicket;

/// [`question`](Self::question) says what has to be read. Then it [`is_fresh`](Self::is_fresh), and is
/// [`served`](Self::served), or it is [`past`](Self::past) and still of some use. If there was nothing good, the request
/// has [`missed`](Self::missed) after all.
#[derive(Debug)]
pub struct Found {
    ticket: StoreTicket,
    candidate: Candidate,
}

/// Answers up to this size are read whole and kept in memory from then on, if it takes them. Reading
/// larger ones would hold up their first byte.
pub(crate) const SMALL: u64 = 1024 * 1024;

impl Found {
    pub(crate) fn new(ticket: StoreTicket, candidate: Candidate) -> Found {
        Found { ticket, candidate }
    }

    pub(crate) fn ticket(&self) -> &StoreTicket {
        &self.ticket
    }

    /// It is open already, for somebody else. (Another process may have heard of a change, and removed it.)
    pub fn open(&self) -> Option<Arc<Stored>> {
        self.candidate.open.clone().filter(|open| !open.file.is_removed())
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
        self.ticket.is_of_use().then_some(self.ticket)
    }

    pub fn is_fresh(&self, stored: &Stored, now: u64) -> bool {
        stored.shown.is_fresh(now)
    }

    /// The answer in `stored` is not fresh any more: the server has to be asked, and it goes along.
    pub fn past(mut self, stored: Arc<Stored>) -> Option<StoreTicket> {
        let (shown, vary, variant) = (stored.shown.clone(), stored.head.vary, stored.head.variant.clone().into());
        self.ticket.old = Some(Old { shown, vary, variant, body: Body::File(stored) });
        self.missed()
    }

    /// The answer in `stored`. A small one is in memory from now on.
    pub fn served(self, stored: &Arc<Stored>, now: u64) -> Served {
        let ticket = self.ticket;
        if let Some(asked) = &ticket.disk {
            asked.hit();
        }
        let (head, part) = stored.shown.cut(&ticket.info, stored.head.len, now);
        // (Only the whole of it is worth a place in memory.)
        let is_whole = part == Some((0, stored.head.len)) && head.status != 206;
        let body = if is_whole { ticket.keep(stored, now) } else { None };
        let file = part.filter(|_| body.is_none()).map(|(from, len)| (stored.file.clone(), stored.at + from, len));
        Served { head: CachedResponse { body, ..head }, file, stored: Some(stored.clone()) }
    }
}
