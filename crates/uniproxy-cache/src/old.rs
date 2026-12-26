//! Answers that are not fresh any more: when one is given all the same, and how the server is asked whether it is
//! still good, instead of for the whole of it.
//!
//! A change of the resource that this proxy hears of ends an old answer at once, also one that a request has found
//! already and waits with.

use std::rc::Rc;
use std::sync::Arc;

use uniproxy_io::file::File;

use crate::disk::Stored;
use crate::flight::{Coming, Flights, Heard, Lead, Renewed, Seat, Turn};
use crate::cache::PendingKey;
use crate::policy;
use crate::shown::{Shown, Validators};
use crate::store::head_cost;
use crate::view::{CachedResponse, ResponseView};
use crate::writer::StoreTicket;

#[derive(Debug, Clone)]
pub(crate) enum Body {
    Memory(Rc<[u8]>),
    File(Arc<Stored>),
}

impl Body {
    fn len(&self) -> u64 {
        match self {
            Body::Memory(body) => body.len() as u64,
            Body::File(stored) => stored.head.len,
        }
    }
}

/// An answer that was good once.
#[derive(Debug, Clone)]
pub(crate) struct Old {
    pub shown: Arc<Shown>,
    pub vary: u8,
    pub variant: Box<[u8]>,
    pub body: Body,
}

/// What an old answer is good for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Use {
    /// To be given at once, while it is renewed.
    Updating,
    /// To stand in for a server that has no answer.
    Error,
}

/// A stored answer for a client.
#[derive(Debug)]
pub struct Served {
    /// Its `body` is there if it is in memory.
    pub head: CachedResponse,
    /// Where the body is otherwise: these bytes of the file. `None`: there is none to send.
    pub file: Option<(Arc<File>, u64, u64)>,
    /// To be kept until the last byte is gone: closing a file that was removed is not for everybody.
    pub stored: Option<Arc<Stored>>,
}

/// An answer that is still on its way, for a client.
#[derive(Debug)]
pub struct Follows {
    pub head: CachedResponse,
    /// Which part of the body comes with it: from there on, and how much, if that is known. `None`: nothing of it.
    pub part: Option<(u64, Option<u64>)>,
}

/// Why an answer that is on its way does not help.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unfit {
    /// It is for others: those who ask as this request does [`join`](StoreTicket::join) after what was heard.
    OtherVariant,
    /// The part that is asked for will be long in coming.
    Far,
}

/// So much of an answer that is on its way may still have to come before the part that a client wants.
const NEAR: u64 = 1024 * 1024;

impl StoreTicket {
    /// Whether nothing has changed the resource since the request has come.
    fn is_unchanged(&self) -> bool {
        let inner = self.inner.borrow();
        !inner.forgotten.has_changed(inner.bucket(&self.info.primary), self.asked)
    }

    /// Whether there is an old answer, whatever it is good for.
    pub fn has_old(&self) -> bool {
        self.old.is_some()
    }

    /// Whether there is an old answer that may be given to the client.
    pub fn old_is_good(&self, how: Use, now: u64) -> bool {
        self.old.as_ref().is_some_and(|old| {
            let life = &old.shown.life;
            let until = match how {
                Use::Updating => life.updating,
                Use::Error => life.error,
            };
            old.shown.age(now) < until
        }) && self.is_unchanged()
    }

    /// The old answer, as it is now.
    pub fn serve_old(&self, now: u64) -> Option<Served> {
        let old = self.old.as_ref()?;
        Some(match &old.body {
            Body::Memory(_) if old.shown.is_current(&self.info) => Served { head: old.shown.not_modified(now), file: None, stored: None },
            Body::Memory(body) => {
                let head = old.shown.whole(Some(body.len() as u64), now);
                Served { head: CachedResponse { body: (!self.info.head).then(|| Rc::clone(body)), ..head }, file: None, stored: None }
            }
            Body::File(stored) => {
                let (head, part) = old.shown.cut(&self.info, stored.head.len, now);
                Served { head, file: part.map(|(from, len)| (stored.file.clone(), stored.at + from, len)), stored: Some(stored.clone()) }
            }
        })
    }

    /// The fields that ask the server whether the old answer is still good; empty if it cannot be asked.
    pub fn conditions(&self) -> Vec<(&'static str, &[u8])> {
        let Some(old) = &self.old else { return Vec::new() };
        let Validators { etag, last_modified } = &old.shown.origin;
        [("if-none-match", &etag[..]), ("if-modified-since", &last_modified[..])].into_iter().filter(|(_, value)| !value.is_empty()).collect()
    }

    /// The server has said with `resp`, a 304, that the old answer is still good: it is fresh again, here and on
    /// the disk, and for those who wait for `lead`. False: that does not go together, and it has to be fetched anew.
    pub fn renew(&mut self, resp: &ResponseView<'_>, now: u64, lead: Option<Lead>) -> Result<(), Option<Lead>> {
        let cfg = self.inner.borrow().cfg;
        let origin = self.origin.take().unwrap_or_else(|| Validators::of(resp.headers.iter().copied()));
        let renewed = match &self.old {
            Some(old) if self.is_unchanged() => policy::renewed(&cfg, &old.shown, old.vary, resp, now, &origin),
            _ => None,
        };
        let (Some(shown), Some(old)) = (renewed, &mut self.old) else { return Err(lead) };
        old.shown = Arc::new(shown);
        let news = Renewed { shown: old.shown.clone(), vary: old.vary, variant: old.variant.clone(), len: old.body.len() };
        if let Some(lead) = &lead {
            lead.renewed(news, now);
        }
        self.refresh();
        // (Who comes until the file says it as well hears it from the others.)
        if let (Some(disk), Some(old)) = (&self.disk, &self.old) {
            disk.renew(old, lead);
        }
        Ok(())
    }

    /// Another request has had an answer renewed. False: that was not the one that is here.
    pub fn renew_as(&mut self, news: &Renewed) -> bool {
        let Some(old) = &mut self.old else { return false };
        let is_same = old.shown.origin == news.shown.origin && old.vary == news.vary && old.variant == news.variant && old.body.len() == news.len;
        if is_same {
            old.shown = news.shown.clone();
            self.refresh();
        }
        is_same
    }

    /// The old answer has been renewed: so is the one in the memory of this thread.
    fn refresh(&self) {
        let Some(old) = &self.old else { return };
        let mut guard = self.inner.borrow_mut();
        let inner = &mut *guard;
        let bucket = inner.bucket(&self.info.primary);
        let key = &self.info.primary.key;
        if inner.forgotten.has_changed(bucket, self.asked) {
            return;
        }
        let is_same = |id: &u32| {
            let entry = inner.store.get(*id);
            entry.is_for(key, old.vary, &old.variant) && entry.shown.origin == old.shown.origin && entry.shown.response_time <= old.shown.response_time
        };
        let Some(id) = inner.store.find(bucket, key).into_iter().find(is_same) else { return };
        let (before, body) = (inner.store.get(id).cost, inner.store.get(id).body.len());
        let cost = head_cost(key.len(), old.variant.len(), &old.shown.headers) + body;
        inner.store.touch(id);
        // (It is the last one that would have to go for its own fields.)
        if cost > before && !inner.make_room(cost - before) {
            return;
        }
        if inner.store.find(bucket, key).contains(&id) {
            inner.store.renew(id, old.shown.clone(), self.asked, cost);
        }
    }

    /// The server has another answer now, which is not for the cache: the old one goes.
    pub fn forget_old(&mut self) {
        let Some(old) = self.old.take() else { return };
        let mut inner = self.inner.borrow_mut();
        let bucket = inner.bucket(&self.info.primary);
        let key = &self.info.primary.key;
        inner.store.remove_all(bucket, |e| e.is_for(key, old.vary, &old.variant) && Arc::ptr_eq(&e.shown, &old.shown));
        if let (Some(disk), Body::File(stored)) = (&self.disk, &old.body) {
            disk.remove(stored);
        }
    }

    // ---- Together with others -------------------------------------------------------------------------

    fn flights(&self) -> Option<Arc<Flights>> {
        self.inner.borrow().flights.clone()
    }

    /// `vary`: what the answer varies on, as far as that is known.
    pub(crate) fn key(&self, vary: u8) -> PendingKey {
        PendingKey { primary: self.info.primary.key.clone().into(), vary, variant: self.info.variants.encode(vary).into() }
    }

    /// Whether the request may wait for what others fetch, or others for it. `false` for what was not for others the
    /// last time, unless there is an old answer.
    pub fn may_share(&self, now: u64) -> bool {
        let inner = self.inner.borrow();
        let Some(flights) = &inner.flights else { return false };
        // (What somebody has a login for is for him alone.)
        let is_common = self.info.may_lookup && self.info.may_store;
        is_common && (self.old.is_some() || self.slice.is_some() || (inner.cfg.coalesce && !flights.is_unshared(&self.key(0), now)))
    }

    /// Waits for the one who fetches it, or becomes the one. `None`: that is not wanted.
    pub(crate) fn turn(&self, vary: u8) -> Option<Turn> {
        let (forgotten, bucket) = {
            let inner = self.inner.borrow();
            (inner.forgotten.clone(), inner.bucket(&self.info.primary))
        };
        Some(self.flights()?.turn(self.key(vary), self.asked, |asked| forgotten.has_changed(bucket, asked)))
    }

    /// The same for what is known of the answer to the request so far: `after` is what another fetch has come to.
    pub fn join(&self, after: Option<&Heard>) -> Option<(Option<Lead>, Seat)> {
        let vary = match after {
            Some(Heard::Comes(coming)) => coming.vary,
            _ => 0,
        };
        Some(match self.turn(vary)? {
            Turn::Lead(lead, seat) => (Some(lead), seat),
            Turn::Wait(seat) => (None, seat),
        })
    }

    /// Whether the server has failed to answer this a moment ago, so that who has an old answer need not wait for
    /// the next failure.
    pub fn has_just_failed(&self, now: u64) -> bool {
        self.inner.borrow().flights.as_ref().is_some_and(|flights| flights.has_failed(&self.key(0), now))
    }

    /// The client's answer, made of the one that comes.
    pub fn follow(&self, coming: &Coming, seat: &Seat, now: u64) -> Result<Follows, Unfit> {
        if coming.vary != 0 && *self.info.variants.encode(coming.vary) != *coming.variant {
            return Err(Unfit::OtherVariant);
        }
        let shown = &coming.shown;
        let Some(len) = coming.len else {
            if shown.is_current(&self.info) {
                return Ok(Follows { head: shown.not_modified(now), part: None });
            }
            return Ok(Follows { head: shown.whole(None, now), part: (!self.info.head).then_some((0, None)) });
        };
        let (head, part) = shown.cut(&self.info, len, now);
        let is_near = part.is_none_or(|(from, _)| from <= seat.has_come().saturating_add(NEAR));
        if is_near { Ok(Follows { head, part: part.map(|(from, len)| (from, Some(len))) }) } else { Err(Unfit::Far) }
    }

    /// Whether a part of the answer is asked for.
    pub fn wants_part(&self) -> bool {
        !self.info.range.is_empty()
    }

    /// Whether the client gets no body: it has sent a HEAD.
    pub fn is_for_head(&self) -> bool {
        self.info.head
    }

    /// All of the answer has been read: this thread keeps it as well, if it is small enough and is not here yet.
    pub fn keep_copy(self, coming: &Coming, seat: &Seat, now: u64) {
        let is_wanted = {
            let inner = self.inner.borrow();
            let found = inner.store.find(inner.bucket(&self.info.primary), &self.info.primary.key);
            let is_here = found.into_iter().any(|id| {
                let entry = inner.store.get(id);
                entry.is_for(&self.info.primary.key, coming.vary, &coming.variant) && entry.shown.response_time >= coming.shown.response_time
            });
            !is_here && coming.shown.is_fresh(now)
        };
        if is_wanted && let Some(body) = seat.body() {
            self.keep_all((&coming.shown, coming.vary), &body, now);
        }
    }
}
