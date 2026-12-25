//! Responses the proxy makes itself (error pages, rule replies, redirects, cache hits), as
//! complete HTTP/1.1 messages, and the `http-after-response` rules over them.
//!
//! The protocol adapters turn such a message into what their client reads: HTTP/1 sends the
//! bytes (without the body for HEAD), HTTP/2 converts them to frames.

use std::rc::Rc;
use std::time::Duration;

use uniproxy_core::pace::Pace;
use uniproxy_h1::{Header, Request, Status, Version, parse_response};
use uniproxy_rt::Parting;

use crate::client_conn::ClientConn;
use crate::ctx::{ReqCtx, ResCtx};
use crate::exchange::Exchange;
use crate::fields::Room;
use crate::head::{method_bytes, method_from};
use crate::place::Place;
use crate::service::Worker;
use crate::site_opts::CaptureSlots;
use crate::timeline::Arrival;
use crate::files::Quick;
use crate::txn::Txn;

/// Why a request does not go to a server, or not yet.
pub(crate) enum Halt {
    Over(Over),
    /// The request is decided again after a wait. The rules go on from `resume`; without it
    /// none has run yet.
    Wait { why: Wait, resume: Option<Box<Resume>> },
}

/// How a request ends without a server.
pub(crate) enum Over {
    /// The proxy answers itself.
    Reply(OwnReply),
    /// Nobody answers: a rule breaks off the whole connection (`reject`, `silent-drop`).
    Part(Parting),
    /// A file, for those who have asked for this ([`Memo::quick`](crate::decide::Memo)).
    File(Quick),
}

/// An answer of the proxy itself, as an HTTP/1.1 message.
pub(crate) struct OwnReply {
    pub bytes: Vec<u8>,
    /// A rule has refused the request.
    pub denied: bool,
    /// The connection ends afterwards.
    pub close: bool,
    /// The client is held this long first (`tarpit`).
    pub delay: Option<Duration>,
    /// It comes from the cache.
    pub cached: bool,
    /// The bandwidth limits that its body is under.
    pub pace: Pace,
}

/// What a request waits for.
pub(crate) enum Wait {
    /// `pause`: the time.
    Time(Duration),
    /// The body: `enough` bytes of it, or all, for at most `time`.
    Body { enough: usize, time: Duration, no_fail: bool },
    /// A password is checked, off the event loop: the credentials of `header` in `list`.
    Password { list: String, header: Option<Vec<u8>> },
    /// `do-resolve`: the name is looked up by the `resolvers` section.
    Lookup(uniproxy_rules::Lookup),
}

/// Where a rule evaluation stopped to wait: the list it was in (`in_route`: the route's rules,
/// else the site's), the rule that goes on next, and what the rules have changed so far.
pub(crate) struct Resume {
    pub in_route: bool,
    pub next: usize,
    pub edits: uniproxy_rules::Edits,
}

impl Halt {
    pub(crate) fn reply(bytes: Vec<u8>, close: bool) -> Halt {
        Halt::Over(Over::Reply(OwnReply::of(bytes, close)))
    }
}

impl OwnReply {
    pub(crate) fn of(bytes: Vec<u8>, close: bool) -> OwnReply {
        OwnReply { bytes, denied: false, close, delay: None, cached: false, pace: Pace::default() }
    }
}

/// A request as received: what rules over a generated reply can still ask about.
pub(crate) struct ReqParts<'a> {
    pub conn: &'a ClientConn,
    pub came: Arrival,
    pub req: Request<'a, 'a>,
    pub place: Place<'a>,
    pub txn: Option<Rc<Txn>>,
}

impl ReqParts<'_> {
    /// The request as the rules see it (no authentication: the reply is already decided).
    pub(crate) fn ctx(&self) -> ReqCtx<'_> {
        ReqCtx {
            conn: self.conn.info(),
            came: self.came,
            req: &self.req,
            auth: None,
            speaks: self.conn.speaks,
            place: self.place,
            txn: self.txn.as_deref(),
            body: None,
        }
    }
}

/// An owned copy of a request, for the rules that run once its buffer is gone.
pub(crate) struct ReqSnapshot {
    conn: Rc<ClientConn>,
    came: Arrival,
    method: Vec<u8>,
    target: Vec<u8>,
    version: Version,
    headers: Vec<(Vec<u8>, Vec<u8>)>,
    txn: Option<Rc<Txn>>,
}

impl ReqSnapshot {
    pub(crate) fn of(req: &Request<'_, '_>, conn: &Rc<ClientConn>, parts: &ReqParts<'_>) -> ReqSnapshot {
        ReqSnapshot {
            conn: conn.clone(),
            came: parts.came,
            method: method_bytes(&req.method).to_vec(),
            target: req.target.to_vec(),
            version: req.version,
            headers: req.headers.iter().map(|h| (h.name.to_vec(), h.value.to_vec())).collect(),
            txn: parts.txn.clone(),
        }
    }

    /// Runs `f` with the request as the response rules of `route` see it.
    pub(crate) fn with_ctx<R>(&self, w: &Worker, site: usize, route: usize, f: impl FnOnce(ReqCtx<'_>) -> R) -> R {
        let headers: Vec<Header<'_>> = self.headers.iter().map(|(n, v)| Header { name: n, value: v }).collect();
        let req = Request { method: method_from(&self.method), target: &self.target, version: self.version, headers: &headers };
        f(ReqCtx {
            conn: self.conn.info(),
            came: self.came,
            req: &req,
            auth: None,
            txn: self.txn.as_deref(),
            body: None,
            speaks: self.conn.speaks,
            place: Place { w, tls: self.conn.tls.is_some(), site: Some(site), route: Some(route) },
        })
    }
}

/// Where a generated reply to a routed request comes from: the site's pages, and the request
/// snapshot that `http-after-response` needs.
#[derive(Clone, Copy)]
pub(crate) struct Pages<'a> {
    pub w: &'a Worker,
    pub site: usize,
    pub route: usize,
    pub snap: Option<&'a ReqSnapshot>,
}

impl Pages<'_> {
    /// The site's page for `status`, after `http-after-response`.
    pub(crate) fn render(&self, status: u16, close: bool, ex: &Exchange) -> Vec<u8> {
        self.finish(self.w.svc.errors.generated(Some(self.site), status, &[], close), close, ex)
    }

    /// `bytes` after `http-after-response`.
    pub(crate) fn finish(&self, bytes: Vec<u8>, close: bool, ex: &Exchange) -> Vec<u8> {
        match self.snap {
            Some(s) => s.with_ctx(self.w, self.site, self.route, |ctx| after_response(&ctx, ex, bytes, close)),
            // No snapshot: neither the site nor the route has rules for responses.
            None => bytes,
        }
    }
}

/// `http-after-response`, for a response the proxy made: the route's rules, then the site's.
/// A rule that breaks the reply (a status no client accepts, a reply that does not parse, or a
/// rule that answers) turns it into HAProxy's 500 page for the site, once: the rules do not run
/// again on that page.
pub(crate) fn after_response(ctx: &ReqCtx<'_>, ex: &Exchange, bytes: Vec<u8>, close: bool) -> Vec<u8> {
    let Place { w, site: Some(site), route, .. } = ctx.place else { return bytes };
    let own = [route.map(|r| &w.svc.route_after[r]), Some(&w.svc.site_rules[site].after)];
    let sets = || own.iter().flatten().filter(|s| !s.is_empty());
    if sets().next().is_none() {
        return bytes;
    }
    let [_, slots] = &w.svc.site_ext[site].captures;
    apply_after(sets().copied(), ctx, ex, &bytes, close, slots).unwrap_or_else(|| w.svc.errors.generated(Some(site), 500, &[], close))
}

/// The after-response sets over a complete response. `None` when the result is not a final
/// response (a rule answered, or the status is outside 200..=599) or the bytes do not parse.
fn apply_after<'s>(
    sets: impl Iterator<Item = &'s uniproxy_rules::RuleSet>,
    ctx: &ReqCtx<'_>,
    ex: &Exchange,
    bytes: &[u8],
    close: bool,
    slots: &CaptureSlots,
) -> Option<Vec<u8>> {
    let (mut hs, limits) = Room::for_own(bytes);
    let Ok(Status::Complete { value: resp, head_len }) = parse_response(bytes, &limits, hs.get()) else {
        return None;
    };
    if let Some(txn) = ctx.txn {
        txn.stick.answered(resp.status);
        txn.capture(true, slots, resp.headers);
    }
    let rctx = ResCtx { req: *ctx, status: resp.status, headers: resp.headers, body: None, backend: None, ex };
    let mut edits = uniproxy_rules::Edits::default();
    let mut scratch = uniproxy_acl::conv::Scratch::default();
    for set in sets {
        if let uniproxy_rules::Verdict::Respond(_) = set.eval(&rctx, &mut scratch, &mut edits) {
            return None;
        }
    }
    if let Some(txn) = ctx.txn {
        txn.keep(&edits);
    }
    let status = edits.status().unwrap_or(resp.status);
    if !(200..=599).contains(&status) {
        return None;
    }
    let reason: &[u8] = match edits.reason() {
        Some(r) => r.as_bytes(),
        None if status == resp.status => resp.reason,
        None => crate::head::reason(status).as_bytes(),
    };
    let body = &bytes[head_len..];
    Some(match edits.response_headers() {
        Some(list) => serialize(status, reason, list.iter().map(|(n, v)| (n.as_slice(), v.as_slice())), body, close),
        None => serialize(status, reason, resp.headers.iter().map(|h| (h.name, h.value)), body, close),
    })
}

/// A reply built by a rule (deny, return, redirect, auth, tarpit).
pub(crate) fn rule_reply(w: &Worker, site: usize, r: &uniproxy_rules::Reply, close: bool) -> Vec<u8> {
    if let Some(page) = &r.error_page {
        return w.svc.errors.rule_reply(Some(site), page, r.status, close);
    }
    let reason = if r.reason.is_empty() { "-" } else { r.reason.as_str() };
    serialize(r.status, reason.as_bytes(), r.headers.iter().map(|(n, v)| (n.as_slice(), v.as_slice())), &r.body, close)
}

/// A complete HTTP/1.1 response from its parts. Framing and connection fields of `headers` are
/// dropped; `content-length` is the body's, and `connection: close` is added when `close`.
pub(crate) fn serialize<'h>(
    status: u16,
    reason: &[u8],
    headers: impl Iterator<Item = (&'h [u8], &'h [u8])>,
    body: &[u8],
    close: bool,
) -> Vec<u8> {
    let mut out = format!("HTTP/1.1 {status} ").into_bytes();
    out.extend_from_slice(reason);
    out.extend_from_slice(b"\r\n");
    for (n, v) in headers {
        let ours = [&b"content-length"[..], b"transfer-encoding", b"connection", b"keep-alive", b"upgrade"]
            .iter()
            .any(|b| n.eq_ignore_ascii_case(b));
        if ours {
            continue;
        }
        out.extend_from_slice(n);
        out.extend_from_slice(b": ");
        out.extend_from_slice(v);
        out.extend_from_slice(b"\r\n");
    }
    // These have no body, whatever a rule gives them.
    let body = if matches!(status, 204 | 304) { &[][..] } else { body };
    if status != 204 {
        out.extend_from_slice(format!("content-length: {}\r\n", body.len()).as_bytes());
    }
    if close {
        out.extend_from_slice(b"connection: close\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body);
    out
}

/// `200 OK` with a plain-text body.
pub(crate) fn plain(body: &str, close: bool) -> Vec<u8> {
    serialize(200, b"OK", std::iter::once((&b"content-type"[..], &b"text/plain"[..])), body.as_bytes(), close)
}

/// A cache hit (or a 304 from the cache). Its headers already hold `Content-Length` and `Age`.
/// `alt_svc`: the proxy's own, for a response without one.
pub(crate) fn cached(c: &uniproxy_cache::CachedResponse, alt_svc: Option<&[u8]>, close: bool) -> Vec<u8> {
    let reason = uniproxy_rules::eval::reason_phrase(c.status);
    let mut out = format!("HTTP/1.1 {} {}\r\n", c.status, if reason.is_empty() { "-" } else { reason }).into_bytes();
    for h in &c.headers {
        out.extend_from_slice(&h.name);
        out.extend_from_slice(b": ");
        out.extend_from_slice(&h.value);
        out.extend_from_slice(b"\r\n");
    }
    if let Some(value) = alt_svc.filter(|_| !c.headers.iter().any(|h| h.name.eq_ignore_ascii_case(b"alt-svc"))) {
        out.extend_from_slice(b"alt-svc: ");
        out.extend_from_slice(value);
        out.extend_from_slice(b"\r\n");
    }
    if close {
        out.extend_from_slice(b"connection: close\r\n");
    }
    out.extend_from_slice(b"\r\n");
    if let Some(b) = &c.body {
        out.extend_from_slice(b);
    }
    out
}

/// The status of a serialized response (0 when it is not one).
pub(crate) fn status_of(resp: &[u8]) -> u16 {
    resp.get(9..12).and_then(|d| std::str::from_utf8(d).ok()?.parse().ok()).unwrap_or(0)
}

/// The length of the head of a serialized response.
pub(crate) fn head_len(resp: &[u8]) -> usize {
    memchr::memmem::find(resp, b"\r\n\r\n").map_or(resp.len(), |i| i + 4)
}
