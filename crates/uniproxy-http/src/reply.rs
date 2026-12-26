//! Responses the proxy makes itself (error pages, rule replies, redirects, cache hits), as
//! complete HTTP/1.1 messages, and the `http-after-response` rules over them.
//!
//! The protocol adapters turn such a message into what their client reads: HTTP/1 sends the
//! bytes (without the body for HEAD), HTTP/2 converts them to frames.

use std::ops::Deref;
use std::rc::Rc;
use std::sync::Arc;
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
use crate::stats_page::{Ask, Text};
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
    /// The body, if others have it too (it is in the cache): `bytes` is only the head then.
    pub shared: Option<Shared>,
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

/// The body of an answer that others have too.
pub(crate) enum Shared {
    /// Of the cache of this thread.
    Cached(Rc<[u8]>),
    /// A statistics page.
    Page(Arc<Text>),
}

impl Deref for Shared {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match self {
            Shared::Cached(body) => body,
            Shared::Page(text) => text,
        }
    }
}

/// What a request waits for.
pub(crate) enum Wait {
    /// `pause`: the time.
    Time(Duration),
    /// The body: `enough` bytes of it, or all, for at most `time`.
    Body { enough: usize, time: Duration, no_fail: bool },
    /// The end of the handshake: what came before it may be a repetition.
    Handshake,
    /// A password is checked, off the event loop: the credentials of `header` in `list`.
    Password { list: String, header: Option<Vec<u8>> },
    /// Somebody else is asked (`do-resolve`, `do-ocsp-request`).
    Lookup(uniproxy_rules::Question),
    /// A service is asked whether the request may go on (`forward_auth`).
    Vouch(Box<crate::forward_auth::Question>),
    /// The statistics page is made, or changes servers.
    Statistics(Ask),
}

/// Which request-phase rule list [`Resume`] stopped inside.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResumeStage {
    SiteReq,
    Switching,
    /// What the engines of the site are asked before the rules of this route.
    Backend(usize),
    RouteReq(usize),
}

/// Where a rule evaluation stopped to wait: the list it was in, the rule of it that goes on next, and
/// what the rules have changed so far.
pub(crate) struct Resume {
    /// Which request-phase rule list was running. When `RouteReq(r)`, the request keeps route `r`:
    /// what its rules have rewritten, or a condition that has changed meanwhile, must not take it to
    /// another one, whose rules would then begin at `next`.
    pub stage: ResumeStage,
    pub next: usize,
    pub edits: uniproxy_rules::Edits,
    /// The rule that waits, if one does.
    pub rule: Option<std::sync::Arc<uniproxy_rules::Pos>>,
}

impl Resume {
    pub(crate) fn route(&self) -> Option<usize> {
        match self.stage {
            ResumeStage::Backend(r) | ResumeStage::RouteReq(r) => Some(r),
            ResumeStage::SiteReq | ResumeStage::Switching => None,
        }
    }
}

impl Halt {
    pub(crate) fn reply(bytes: Vec<u8>, close: bool) -> Halt {
        Halt::Over(Over::Reply(OwnReply::of(bytes, close)))
    }
}

impl OwnReply {
    pub(crate) fn of(bytes: Vec<u8>, close: bool) -> OwnReply {
        OwnReply { bytes, shared: None, denied: false, close, delay: None, cached: false, pace: Pace::default() }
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
    /// See [`Place::as_proxy`].
    as_proxy: bool,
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
            as_proxy: parts.place.as_proxy,
        }
    }

    /// Client IP address of the snapshotted connection, for lookup attribution.
    pub(crate) fn client_ip(&self) -> Option<std::net::IpAddr> {
        self.conn.peer.ip()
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
            place: Place { w, front: self.conn.front, site: Some(site), route: Some(route), as_proxy: self.as_proxy },
        })
    }
}

/// Where a generated reply to a routed request comes from: the site's pages, and the request
/// snapshot that `http-after-response` needs.
#[derive(Clone, Copy)]
pub(crate) struct Pages<'a> {
    pub w: &'a Rc<Worker>,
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

/// `http-after-response` for a response whose body is kept separate, for others have it too (a hit
/// of the cache, a statistics page). Runs the rules over the head alone without copying the body.
pub(crate) fn after_response_with_body<B: Deref<Target = [u8]>>(
    ctx: &ReqCtx<'_>,
    ex: &Exchange,
    head: Vec<u8>,
    body: Option<B>,
    close: bool,
) -> (Vec<u8>, Option<B>) {
    let Place { w, site: Some(site), route, .. } = ctx.place else { return (head, body) };
    let own = [route.map(|r| &w.svc.route_after[r]), Some(&w.svc.site_rules[site].after)];
    let sets = || own.iter().flatten().filter(|s| !s.is_empty());
    if sets().next().is_none() {
        return (head, body);
    }
    let [_, slots] = &w.svc.site_ext[site].captures;
    let body_len = body.as_deref().map(|b| b.len());
    match apply_after_head(sets().copied(), ctx, ex, &head, body_len, close, slots) {
        Some((new_head, keep_body)) => (new_head, keep_body.then_some(body).flatten()),
        None => (w.svc.errors.generated(Some(site), 500, &[], close), None),
    }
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
    let head_len = head_len(bytes);
    let body = bytes.get(head_len..).unwrap_or(b"");
    let (mut out, keep_body) = apply_after_head(sets, ctx, ex, &bytes[..head_len], Some(body.len()), close, slots)?;
    if keep_body {
        out.extend_from_slice(body);
    }
    Some(out)
}

/// Evaluates `http-after-response` over `head_bytes` and returns `(serialized_head, keep_body)`. `body_len`: of
/// the body that follows; `None`: there is none, and the head tells of the one that a GET would get.
fn apply_after_head<'s>(
    sets: impl Iterator<Item = &'s uniproxy_rules::RuleSet>,
    ctx: &ReqCtx<'_>,
    ex: &Exchange,
    head_bytes: &[u8],
    body_len: Option<usize>,
    close: bool,
    slots: &CaptureSlots,
) -> Option<(Vec<u8>, bool)> {
    let (mut hs, limits) = Room::for_own(head_bytes);
    let Ok(Status::Complete { value: resp, .. }) = parse_response(head_bytes, &limits, hs.get()) else {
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
    let keep_body = status >= 200 && !matches!(status, 204 | 304);
    let told = || resp.headers.iter().find(|h| h.name.eq_ignore_ascii_case(b"content-length")).and_then(|h| std::str::from_utf8(h.value).ok()?.parse().ok());
    let len = match body_len {
        Some(n) => keep_body.then_some(n as u64),
        // (A 304 that is another answer now has an empty body.)
        None if resp.status == 304 && keep_body => Some(0),
        None if keep_body || resp.status == status => told(),
        None => None,
    };
    let head = match edits.response_headers() {
        Some(list) => serialize_head(status, reason, list.iter().map(|(n, v)| (n.as_slice(), v.as_slice())), len, close),
        None => serialize_head(status, reason, resp.headers.iter().map(|h| (h.name, h.value)), len, close),
    };
    Some((head, keep_body))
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
    // Interim, 204 and 304 responses carry no body, whatever a rule gives them.
    let body = (status >= 200 && !matches!(status, 204 | 304)).then_some(body);
    let mut out = serialize_head(status, reason, headers, body.map(|b| b.len() as u64), close);
    out.extend_from_slice(body.unwrap_or_default());
    out
}

/// The head of [`serialize`]. `length`: what it says of the body, if it says anything.
pub(crate) fn serialize_head<'h>(
    status: u16,
    reason: &[u8],
    headers: impl Iterator<Item = (&'h [u8], &'h [u8])>,
    length: Option<u64>,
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
    if let Some(length) = length {
        out.extend_from_slice(format!("content-length: {length}\r\n").as_bytes());
    }
    if close {
        out.extend_from_slice(b"connection: close\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out
}

/// `200 OK` with a plain-text body.
pub(crate) fn plain(body: &str, close: bool) -> Vec<u8> {
    serialize(200, b"OK", std::iter::once((&b"content-type"[..], &b"text/plain"[..])), body.as_bytes(), close)
}

/// A cache hit's head alone, paired with the shared `Rc<[u8]>` body so concurrent streams share
/// one allocation without copying.
pub(crate) fn cached_head(c: &uniproxy_cache::CachedResponse, alt_svc: Option<&[u8]>, close: bool) -> (Vec<u8>, Option<Rc<[u8]>>) {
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
    (out, c.body.clone())
}

/// The status of a serialized response (0 when it is not one).
pub(crate) fn status_of(resp: &[u8]) -> u16 {
    resp.get(9..12).and_then(|d| std::str::from_utf8(d).ok()?.parse().ok()).unwrap_or(0)
}

/// The length of the head of a serialized response.
pub(crate) fn head_len(resp: &[u8]) -> usize {
    memchr::memmem::find(resp, b"\r\n\r\n").map_or(resp.len(), |i| i + 4)
}
