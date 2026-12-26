//! An answer from the cache on the disk. It was stored as it went to a client, behind the rules on
//! responses and the compression: only `http-after-response` runs on it, as on one from memory.

use std::sync::Arc;
use std::time::Duration;

use uniproxy_cache::disk::Stored;
use uniproxy_cache::{Found, Served};
use uniproxy_config::model::HeaderRules;
use uniproxy_core::pace::Way;
use uniproxy_core::sessions::Session;
use uniproxy_files::Content::Stretch;
use uniproxy_h1::{BodyKind, Header, Response, Version};
use uniproxy_rt::file::Disk;
use uniproxy_rt::{self as rt, aside};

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

/// Answers with what was found, and returns whether the client connection can take another request.
/// `None`: it is no answer after all, and the servers have to be asked.
pub(super) async fn serve<O: Outlet>(out: &mut O, found: Box<Found>, plan: &mut Plan, session: &Session, pages: Pages<'_>, ex: &mut Exchange) -> Option<Result<bool, Fail>> {
    match open(&found).await {
        Some(stored) => Some(send(out, *found, stored, plan, session, pages, ex).await),
        None => {
            plan.cache_ticket = found.missed().map(Box::new);
            None
        }
    }
}

/// Opens the file: at once if somebody has it open or the kernel has it in memory, else on another
/// thread.
async fn open(found: &Found) -> Option<Arc<Stored>> {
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

/// (`stored` outlives what reads from it: it sees to it that a file which was removed meanwhile is not
/// closed on this thread.)
async fn send<O: Outlet>(out: &mut O, found: Found, stored: Arc<Stored>, plan: &mut Plan, session: &Session, pages: Pages<'_>, ex: &mut Exchange) -> Result<bool, Fail> {
    let w = pages.w;
    let close = plan.client_close || has_body(plan);
    let Served { head, file, .. } = found.served(&stored, unix_now());
    let (content, at, len) = match (head.body, file) {
        (Some(body), _) => {
            let len = body.len() as u64;
            (Content::Memory(body), 0, len)
        }
        (None, Some((file, at, len))) => (Content::Disk(file), at, len),
        (None, None) => (Content::Memory(Vec::new().into()), 0, 0),
    };
    let body = Reader::new(content, &Stretch { from: at, len });
    let fields: Vec<Header<'_>> = head.headers.iter().map(|h| Header { name: &h.name, value: &h.value }).collect();
    let resp = Response { version: Version::Http11, status: head.status, reason: reason(head.status).as_bytes(), headers: &fields };
    let kind = if head.status == 304 || plan.client_head { BodyKind::None } else { BodyKind::Length(len) };
    (ex.status, ex.cached) = (head.status, true);
    if let Some(txn) = &plan.txn {
        txn.stick.answered(head.status);
        txn.capture(true, &w.svc.site_ext[plan.site].captures[1], resp.headers);
    }

    let pace = std::mem::take(&mut plan.pace);
    let after = if after_rules_apply(&pages, plan) {
        Box::pin(after_rules(&pages, &resp, None, plan, ex)).await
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
    let idle = plan.times.towards_client().or(after.server, after.client).at(&pace, Way::Down);
    let kind = kind_after(resp.status, kind, plan.client_head);
    ex.status = resp.status;
    ex.stages.answered = Some(rt::now());

    let told = fields.iter().find(|h| h.name == b"content-length").map(|h| h.value);
    // The fields of the site and of the route are in it already.
    let none = HeaderRules::default();
    let shown = Head {
        resp,
        rules: [&none, &none],
        body: kind,
        keep_length: told.filter(|_| kind == BodyKind::None && resp.status >= 200 && !matches!(resp.status, 204 | 304)),
        close: close || session.stops(w.svc.opts.close_spread),
        upgrade: false,
        alt_svc: plan.alt_svc.then_some(w.svc.alt_svc.as_deref()).flatten(),
        varies: false,
    };
    let open = !shown.close;
    out.start(&shown).map_err(|()| Fail::Answer(500, "ID"))?;
    let relayed = out
        .relay(Body {
            source: Source::Files(&body),
            buf: &mut Some(rt::small_buf_pool().get()),
            kind,
            limits: &w.svc.limits,
            idle,
            coding: None,
            tap: None,
            trailers: false,
            sent: &ex.bytes_out,
        })
        .await;
    relayed.map(|()| open).map_err(|e| {
        Fail::Gone(match e {
            BodyError::Sink => "CD",
            BodyError::SinkTimeout => "cD",
            _ => "ID",
        })
    })
}
