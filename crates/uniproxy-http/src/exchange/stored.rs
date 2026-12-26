//! An answer from the cache, beyond those in memory that are found while the request is decided: from the disk, one that
//! is not fresh any more, or one that is still on its way from the server. It was stored as it went to a client,
//! behind the rules on responses and the compression: only `http-after-response` runs on it, as on one from memory.

use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use uniproxy_cache::disk::Stored;
use uniproxy_cache::{CachedResponse, Found, Served, Status, StoreTicket};
use uniproxy_config::model::HeaderRules;
use uniproxy_core::pace::Way;
use uniproxy_core::sessions::Session;
use uniproxy_files::Content::Stretch;
use uniproxy_h1::{BodyKind, Header, Response, Version};
use uniproxy_rt::file::Disk;
use uniproxy_rt::{self as rt, aside};

use super::live;
use super::flow::Flow;
use super::pieces::Sliced;
use super::respond::{Edited, Ruled, after_rules, after_rules_apply, borrowed, kind_after};
use super::{Body, Exchange, Fail, Head, Outlet, Source};
use crate::decide::{Plan, unix_now};
use crate::files::{Content, Reader};
use crate::head::reason;
use crate::io::BodyError;
use crate::reply::Pages;

/// So long may the disk take to give a file. Then the servers are asked, which may be sooner.
const PATIENCE: Duration = Duration::from_secs(2);

/// Whether a body follows the request, which nobody has read.
pub(super) fn has_body(plan: &Plan) -> bool {
    !matches!(plan.body, BodyKind::None | BodyKind::Length(0))
}

/// What there was on the disk.
pub(super) enum Looked {
    /// It is good.
    Fresh(Served),
    /// The servers have to be asked. There may be an old answer in the ticket.
    Miss(Option<Box<StoreTicket>>),
}

pub(super) async fn look(found: Box<Found>) -> Looked {
    let now = unix_now();
    match open(&found).await {
        Some(stored) if found.is_fresh(&stored, now) => Looked::Fresh(found.served(&stored, now)),
        Some(stored) => Looked::Miss(found.past(stored).map(Box::new)),
        None => Looked::Miss(found.missed().map(Box::new)),
    }
}

/// Opens the file: at once if somebody has it open or the kernel has it in memory, else on another
/// thread.
pub(super) async fn open(found: &Found) -> Option<Arc<Stored>> {
    if let Some(open) = found.open() {
        return Some(open);
    }
    let question = found.question(unix_now())?;
    match question.read(Disk::Never) {
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
        read => return read.ok().flatten(),
    }
    match rt::timeout(PATIENCE, aside(move || question.read(Disk::Wait))).await {
        Ok(read) => read?.ok().flatten(),
        Err(_) => {
            found.is_late();
            None
        }
    }
}

/// An answer for the client.
pub(super) struct Ready {
    pub head: CachedResponse,
    pub body: Bytes,
    pub status: Status,
    /// The longest silence of the client, if the rules on the response have changed it.
    pub client: Option<Duration>,
}

pub(super) enum Bytes {
    /// In memory or in a file. (`_stored` outlives what reads from it: it sees to it that a file which was removed
    /// meanwhile is not closed on this thread.)
    Here { reader: Reader, len: u64, _stored: Option<Arc<Stored>> },
    /// On their way.
    Flow(Box<Flow>),
    /// In pieces, some here and some not.
    Sliced(Box<Sliced>),
}

impl Ready {
    pub fn of(served: Served, status: Status) -> Ready {
        let Served { mut head, file, stored } = served;
        let (content, at, len) = match (head.body.take(), file) {
            (Some(body), _) => {
                let len = body.len() as u64;
                (Content::Memory(body), 0, len)
            }
            (None, Some((file, at, len))) => (Content::Disk(file), at, len),
            (None, None) => (Content::Memory(Vec::new().into()), 0, 0),
        };
        Ready { head, body: Bytes::Here { reader: Reader::new(content, &Stretch { from: at, len }), len, _stored: stored }, status, client: None }
    }

    /// Whether the server was not asked for it. (It has said that it knows of no other, when it was asked for that.)
    fn is_cached(&self) -> bool {
        !matches!(self.status, Status::Miss | Status::Expired | Status::Bypass)
    }
}

/// Takes down what the cache has done for the request, once.
pub(super) fn tell(ex: &mut Exchange, plan: &Plan, pages: Pages<'_>, status: Status) {
    ex.cache = Some(status);
    if let Some(cache) = &pages.w.caches[plan.site] {
        cache.count(status);
    }
}

/// Sends it, and returns whether the client connection can take another request. (`ready` is there until the last byte
/// is gone.)
pub(super) async fn send<O: Outlet>(out: &mut O, ready: &Ready, plan: &mut Plan, session: &Session, pages: Pages<'_>, ex: &mut Exchange) -> Result<bool, Fail> {
    let w = pages.w;
    let close = plan.client_close || has_body(plan);
    let Ready { head, body, .. } = ready;
    let (source, kind) = match body {
        Bytes::Here { reader, len, .. } => (Source::Files(reader), BodyKind::Length(*len)),
        Bytes::Flow(flow) => (Source::Flow(flow), flow.kind()),
        Bytes::Sliced(pieces) => (Source::Sliced(pieces), BodyKind::Length(pieces.left())),
    };
    let fields: Vec<Header<'_>> = head.headers.iter().map(|h| Header { name: &h.name, value: &h.value }).collect();
    let resp = Response { version: Version::Http11, status: head.status, reason: reason(head.status).as_bytes(), headers: &fields };
    let kind = if matches!(head.status, 204 | 304) || plan.client_head { BodyKind::None } else { kind };
    (ex.status, ex.cached) = (head.status, ready.is_cached());
    if let Some(txn) = &plan.txn {
        txn.stick.answered(head.status);
        txn.capture(true, &w.svc.site_ext[plan.site].captures[1], resp.headers);
    }

    let pace = std::mem::take(&mut plan.pace);
    let after = if after_rules_apply(&pages, plan) {
        // (The fields of the site and of the route are in it already.)
        Box::pin(after_rules(&pages, (&resp, &[]), None, plan, ex)).await
    } else {
        Ruled::default()
    };
    pace.follow(&after.bandwidth);
    let edited;
    let resp = match &after.edited {
        // (Nobody waits for a body in these rules.)
        None | Some(Edited::Fail(_)) => resp,
        Some(Edited::Reply(bytes)) => return Ok(out.answer(bytes.clone(), plan.client_head, &pace).await.is_ok() && !close),
        Some(Edited::Part(how)) => {
            session.part(*how);
            ex.parted();
            return Ok(false);
        }
        Some(Edited::Head { status, reason, headers }) => {
            edited = headers.as_deref().map(borrowed);
            Response { status: *status, reason, headers: edited.as_deref().unwrap_or(resp.headers), ..resp }
        }
    };
    let idle = plan.times.towards_client().or(after.server, after.client.or(ready.client)).at(&pace, Way::Down);
    let kind = kind_after(resp.status, kind, plan.client_head);
    ex.status = resp.status;
    ex.stages.answered.get_or_insert_with(rt::now);

    let told = fields.iter().find(|h| h.name == b"content-length").map(|h| h.value);
    // The fields of the site and of the route are in it already.
    let none = HeaderRules::default();
    let shown = Head {
        resp,
        rules: [&none, &none],
        body: kind,
        keep_length: told.filter(|_| kind == BodyKind::None && resp.status >= 200 && !matches!(resp.status, 204 | 304)),
        close: close || kind == BodyKind::UntilClose || session.stops(w.svc.opts.close_spread),
        upgrade: false,
        alt_svc: plan.alt_svc.then_some(w.svc.alt_svc.as_deref()).flatten(),
        varies: false,
        goes_on: false,
    };
    let open = !shown.close;
    out.start(&shown).map_err(|()| Fail::Answer(500, "ID"))?;
    let mut buf = Some(rt::small_buf_pool().get());
    let relay = pin!(out.relay(Body {
        source,
        buf: &mut buf,
        kind,
        limits: &w.svc.limits,
        idle,
        coding: None,
        tap: None,
        trailers: false,
        sent: &ex.bytes_out,
    }));
    let relayed = live::telling(plan.txn.as_deref(), |s| s.moved_so_far(None, Some(ex.bytes_out.get())), relay).await;
    let is_ours = matches!(body, Bytes::Here { .. });
    relayed.map(|()| open).map_err(|e| {
        Fail::Gone(match e {
            BodyError::Sink => "CD",
            BodyError::SinkTimeout => "cD",
            _ if is_ours => "ID",
            BodyError::Timeout => "sD",
            _ => "SD",
        })
    })
}
