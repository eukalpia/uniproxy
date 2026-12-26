//! The `http-request` rules (the site's, then the route's) and the choice of the route
//! between them: the site's rules may rewrite what the route is chosen by.

use std::borrow::Cow;
use std::cell::RefCell;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::Ctx as _;
use uniproxy_config::model::RestrictHdrNames;
use uniproxy_core::greeting::Ends;
use uniproxy_core::pace::Pace;
use uniproxy_h1::{BodyKind, Header, Request};
use uniproxy_rt::Parting;
use uniproxy_route::{HeaderLookup, RequestView, RouteId, is_suspicious_path};
use uniproxy_rules::logfmt::RuleInfo;
use uniproxy_rules::{Pos, EditedCtx, Edits, RuleSet, Suspend, Verdict};

use super::plan::{Persistence, unix_now};
use crate::stick::Sticking;
use super::{BODY_SEEN, Deciding, Memo, Vouched, header};
use crate::forward_auth::ForwardAuth;
use crate::ctx::{AuthCtx, ConnInfo, ReqCtx};
use crate::fastcgi::{App, Asked};
use crate::head::{method_bytes, method_from, split_target};
use crate::reply::{self, Halt, Over, OwnReply, Resume, ResumeStage, Wait};
use crate::service::{HttpService, ProxyRoute, RouteRt, UseRoute};
use crate::signed::{Checked, Links, without_cookie};
use crate::site_opts::Restricted;

/// The request as the rules left it, and its route.
pub(super) struct Decided {
    pub route: usize,
    /// What the rules changed; `None` when no rule ran.
    pub edits: Option<Edits>,
    /// Which of the (edited) headers go on, when `http-restrict-req-hdr-names` drops some.
    pub kept: Option<Vec<usize>>,
    /// Evaluated here because its conditions see the request as received.
    pub persistence: Persistence,
    /// The route's `stick:` rules as they came out for this request.
    pub sticking: Option<Sticking>,
    /// What the application is told, on a route to FastCGI.
    pub fastcgi: Option<Asked>,
}

impl Decided {
    /// The request's headers after the rules.
    pub(super) fn headers<'h>(&'h self, req: &Request<'h, 'h>) -> Cow<'h, [Header<'h>]> {
        let all = edited_headers(self.edits.as_ref(), req);
        match &self.kept {
            Some(keep) => only(keep, &all),
            None => all,
        }
    }
}

fn only<'h>(keep: &[usize], all: &[Header<'h>]) -> Cow<'h, [Header<'h>]> {
    Cow::Owned(keep.iter().map(|&i| all[i]).collect())
}

fn edited_headers<'h>(edits: Option<&'h Edits>, req: &Request<'h, 'h>) -> Cow<'h, [Header<'h>]> {
    match edits.and_then(Edits::request_headers) {
        Some(list) => Cow::Owned(list.iter().map(|(n, v)| Header { name: n, value: v }).collect()),
        None => Cow::Borrowed(req.headers),
    }
}

/// The path and the query of an origin-form target.
fn split_origin(origin: &[u8]) -> (&[u8], &[u8]) {
    match origin.iter().position(|&b| b == b'?') {
        Some(i) => (&origin[..i], &origin[i + 1..]),
        None => (origin, b""),
    }
}

/// One evaluation of the request rules.
pub(super) struct Eval<'a> {
    pub(super) d: &'a Deciding<'a>,
    pub(super) memo: &'a Memo,
    pub(super) ctx: ReqCtx<'a>,
    auth: &'a AuthCtx<'a>,
    pub(super) edits: Option<Edits>,
    scratch: Scratch,
}

pub(super) fn run(d: &Deciding<'_>, memo: &Memo) -> Result<Decided, Halt> {
    let svc = &d.w.svc;
    let auth = AuthCtx {
        lists: &svc.userlists,
        header: header(d.parts.req.headers, if d.parts.place.speaks_to_proxy(d.parts.req.target) { b"proxy-authorization" } else { b"authorization" }),
        known: &memo.auth,
        confirmed: &memo.user,
        pending: RefCell::new(None),
    };
    let ctx = ReqCtx {
        txn: d.parts.txn.as_deref(),
        conn: d.conn.info(),
        came: d.parts.came,
        req: &d.parts.req,
        auth: (!svc.userlists.is_empty()).then_some(&auth),
        speaks: d.conn.speaks,
        place: d.parts.place,
        body: memo.body.as_deref(),
    };
    let mut e = Eval { d, memo, ctx, auth: &auth, edits: None, scratch: Scratch::default() };
    // A request that waited in a rule goes on from that rule, with the edits made so far.
    let (site_from, switching_from, route, backend_from, route_from) = match &memo.resume {
        None => (Some(0), Some(0), None, Some(0), 0),
        Some(r) => {
            e.edits = Some(r.edits.clone());
            match r.stage {
                ResumeStage::SiteReq => (Some(r.next), Some(0), None, Some(0), 0),
                ResumeStage::Switching => (None, Some(r.next), None, Some(0), 0),
                ResumeStage::Backend(route) => (None, None, Some(route), Some(r.next), 0),
                ResumeStage::RouteReq(route) => (None, None, Some(route), None, r.next),
            }
        }
    };
    e.rules(&svc.site_rules[d.site.index()].req, ResumeStage::SiteReq, site_from)?;
    e.rules(&svc.site_rules[d.site.index()].switching, ResumeStage::Switching, switching_from)?;
    if svc.site_ext[d.site.index()].asks_for_routes {
        e.keep();
    }
    let route = match route {
        Some(route) => route,
        None => {
            let route = e.route()?;
            if let Some(links) = svc.signed.of(d.site.index(), route) {
                e.check_signature(links, route)?;
            }
            route
        }
    };
    let proxy = svc.routes[route].proxy();
    e.ctx.place.route = Some(route);
    // What the client has announced, and what has come before there was a route: rules may have waited for it.
    let known = match d.body {
        BodyKind::None => None,
        BodyKind::Length(n) => Some(n),
        _ => memo.body.as_ref().map(|b| b.len() as u64),
    };
    if known.is_some_and(|n| svc.body_most.most(d.site.index(), Some(route)).is_some_and(|most| n > most)) {
        return Err(d.error(Some(route), 413));
    }
    // Before the body is waited for, the rules of the route run, or a file or a copy in the cache is sent.
    if !matches!(memo.vouched, Vouched::Yes)
        && let Some(auth) = svc.forward_auth.of(d.site.index(), route)
    {
        return Err(e.ask(auth, route));
    }
    if backend_from == Some(0) {
        if let Some(names) = svc.forward_auth.not_asked(d.site.index(), route) {
            e.forget(names);
        }
        if d.body != BodyKind::None
            && memo.sought < BODY_SEEN
            && let Some(why) = svc.route_body[route].wait(svc.opts.head_timeout)
        {
            return Err(e.wait(why, ResumeStage::Backend(route), 0));
        }
    }
    e.rules(&svc.site_rules[d.site.index()].backend, ResumeStage::Backend(route), backend_from)?;
    e.rules(&svc.route_rules[route].0, ResumeStage::RouteReq(route), Some(route_from))?;
    e.keep();
    // The rules of the route may have made a confusing path out of a clear one.
    if e.edits.as_ref().and_then(Edits::uri).is_some_and(|u| is_suspicious_path(split_origin(&split_target(u).1).0)) {
        return Err(d.error(Some(route), 400));
    }
    if proxy.is_none()
        && let RouteRt::Stats(page) = &svc.routes[route]
    {
        return Err(e.statistics(page, route));
    }
    // After the rules, as HAProxy evaluates it.
    let app = svc.route_fastcgi[route].as_ref();
    // An application sees `X_Foo` as `X-Foo`: such names would get past the rules.
    let default = if app.is_some() { RestrictHdrNames::Delete } else { RestrictHdrNames::Preserve };
    let policy = svc.site_ext[d.site.index()].options.restrict_req_hdr_names.unwrap_or(default);
    let kept = match crate::site_opts::restrict(policy, &edited_headers(e.edits.as_ref(), &d.parts.req)) {
        Restricted::Pass => None,
        Restricted::Keep(keep) => Some(keep),
        Restricted::Reject => return Err(d.error(Some(route), 403)),
    };
    let all_ran = svc.route_rules[route].0.len();
    if app.is_some() && d.body == BodyKind::Chunked && memo.sought < BODY_SEEN {
        // The application is told the size of the body, which is known when all of it is here.
        return Err(e.wait(Wait::Body { enough: BODY_SEEN, time: svc.opts.head_timeout, no_fail: false }, ResumeStage::RouteReq(route), all_ran));
    }
    let persistence = proxy.map(|p| e.persistence(route, p)).unwrap_or_default();
    let fastcgi = app.map(|app| e.asked(app, kept.as_deref(), memo));
    if e.ctx.undecided() {
        return Err(e.wait(e.password(), ResumeStage::RouteReq(route), all_ran));
    }
    let fastcgi = match fastcgi {
        Some(None) => return Err(d.error(Some(route), 400)),
        asked => asked.flatten(),
    };
    let now = crate::stick::clock(svc.epoch);
    let sticking = svc.route_sticks[route].as_deref().map(|rs| e.seen(|ctx, scratch| rs.on_request(ctx, scratch, now)));
    Ok(Decided { route, edits: e.edits, kept, persistence, sticking, fastcgi })
}

impl Eval<'_> {
    /// Runs one rule list from rule `from` (`None`: the list is done already).
    fn rules(&mut self, set: &RuleSet, stage: ResumeStage, from: Option<usize>) -> Result<(), Halt> {
        let Some(from) = from.filter(|_| !set.is_empty()) else {
            return Ok(());
        };
        let verdict = set.eval_from(&self.ctx, &mut self.scratch, self.edits.get_or_insert_with(Edits::default), from);
        if let Some(how) = self.edits.as_ref().and_then(Edits::suspended) {
            let why = match how {
                Suspend::Pause(time) => Wait::Time(time),
                Suspend::Body { time, enough, no_fail } => Wait::Body { enough, time, no_fail },
                Suspend::Handshake => Wait::Handshake,
                Suspend::Answer => self.password(),
                Suspend::Lookup => self.lookup(),
            };
            let next = self.edits.as_ref().map_or(0, Edits::resume_at);
            let rule = self.edits.as_ref().and_then(|e| set.waiting(e)).cloned();
            return Err(self.wait_for(rule, why, stage, next));
        }
        self.edits.iter().for_each(|e| self.memo.moved.set(*e.client()));
        let r = match verdict {
            Verdict::Continue => return Ok(()),
            Verdict::Respond(r) => r,
            Verdict::Reject => return Err(self.part(Parting::Reset)),
            Verdict::Vanish { hops } => return Err(self.part(Parting::Vanish { hops })),
        };
        self.keep();
        if let (true, Some(t)) = (r.refusal, self.ctx.txn) {
            t.stick.refused();
        }
        let route = match stage {
            ResumeStage::Backend(r) | ResumeStage::RouteReq(r) => Some(r),
            ResumeStage::SiteReq | ResumeStage::Switching => None,
        };
        let pace = self.edits.as_ref().map(|e| Pace::of(e.bandwidth())).unwrap_or_default();
        let bytes = reply::rule_reply(self.d.w, self.d.site.index(), &r, self.d.close);
        Err(match self.d.answer(route, bytes, self.d.close) {
            Halt::Over(Over::Reply(own)) => Halt::Over(Over::Reply(OwnReply { denied: r.refusal, delay: r.delay, pace, ..own })),
            other => other,
        })
    }

    /// The rules break off the connection.
    fn part(&self, how: Parting) -> Halt {
        self.keep();
        Halt::Over(Over::Part(how))
    }

    /// Keeps what the rules have set for the log.
    fn keep(&self) {
        if let (Some(t), Some(edits)) = (self.ctx.txn, &self.edits) {
            t.keep(edits);
        }
    }

    /// The password check that the rules have asked for.
    pub(super) fn password(&self) -> Wait {
        let list = self.auth.pending.borrow_mut().take().unwrap_or_default();
        Wait::Password { list, header: self.auth.header.map(<[u8]>::to_vec) }
    }

    /// The answer that `do-resolve` or `do-ocsp-request` waits for.
    fn lookup(&self) -> Wait {
        match self.edits.as_ref().and_then(Edits::wanted) {
            Some(question) => Wait::Lookup(question.clone()),
            // Not reached: the evaluation stops for a lookup only after it has named one.
            None => Wait::Time(Duration::ZERO),
        }
    }

    /// Stops before the rules of `route` until `auth` has said whether the request may go on.
    fn ask(&mut self, auth: &ForwardAuth, route: usize) -> Halt {
        let (d, received) = (self.d, &self.d.parts.req);
        // (The fields of the answer are put into it.)
        self.edits.get_or_insert_with(Edits::default).own_request_headers(&self.ctx);
        let edits = self.edits.as_ref();
        let headers = edited_headers(edits, received);
        let req = Request {
            method: edits.and_then(Edits::method).map_or(received.method, method_from),
            target: edits.and_then(Edits::uri).unwrap_or(received.target),
            version: received.version,
            headers: &headers,
        };
        let host = header(&headers, b"host").unwrap_or(d.target.host);
        let trace = d.parts.txn.as_deref().and_then(|t| t.trace.as_deref());
        let trace = d.w.svc.tracing.as_ref().zip(trace).and_then(|(tracer, t)| t.question(tracer));
        // The client as the rules have left it (`set-src`).
        let moved = edits.and_then(|e| d.conn.moved(e.client()));
        let question = auth.question(d.w, moved.as_ref().unwrap_or(d.conn), d.site.index(), &req, host, edits, trace);
        drop(headers);
        self.wait(Wait::Vouch(Box::new(question)), ResumeStage::Backend(route), 0)
    }

    /// Takes away what a client has sent under `names`, which only a service may say. What a rule has
    /// written stays.
    fn forget(&mut self, names: &[String]) {
        let said = |name: &[u8]| self.edits.as_ref().is_some_and(|e| e.wrote(name));
        let forged: Vec<String> = names.iter().filter(|n| !said(n.as_bytes())).cloned().collect();
        let headers = edited_headers(self.edits.as_ref(), &self.d.parts.req);
        if headers.iter().any(|h| forged.iter().any(|n| uniproxy_rules::same_field(h.name, n.as_bytes()))) {
            drop(headers);
            let edits = self.edits.get_or_insert_with(Edits::default);
            edits.own_request_headers(&self.ctx);
            edits.replace_fields(&forged, Vec::new());
        }
    }

    /// Stops here until `why` is over. The rules go on with rule `next` of `stage`.
    pub(super) fn wait(&mut self, why: Wait, stage: ResumeStage, next: usize) -> Halt {
        self.wait_for(None, why, stage, next)
    }

    /// The same, when it is `rule` that waits.
    fn wait_for(&mut self, rule: Option<Arc<Pos>>, why: Wait, stage: ResumeStage, next: usize) -> Halt {
        let edits = self.edits.take().unwrap_or_default();
        Halt::Wait { why, resume: Some(Box::new(Resume { stage, next, edits, rule })) }
    }

    /// Calls `f` with the request as the rules have left it, and the scratch space of the rules. The
    /// conditions that are evaluated after the rules (`use_server`, `stick`, ...) must see what goes
    /// to the server, not what the client sent.
    pub(super) fn seen<R>(&mut self, f: impl FnOnce(&ReqCtx<'_>, &mut Scratch) -> R) -> R {
        let received = self.d.parts.req;
        let edits = self.edits.as_ref();
        let headers = edited_headers(edits, &received);
        let req = Request {
            method: edits.and_then(Edits::method).map_or(received.method, method_from),
            target: edits.and_then(Edits::uri).unwrap_or(received.target),
            version: received.version,
            headers: &headers,
        };
        let ctx = ReqCtx { req: &req, ..self.ctx };
        f(&ctx, &mut self.scratch)
    }

    /// The route for the request as the site's rules left it.
    fn route(&mut self) -> Result<usize, Halt> {
        let (d, edits) = (self.d, self.edits.as_ref());
        let target = edits.and_then(Edits::uri).unwrap_or(d.parts.req.target);
        let origin = split_target(target).1;
        let (path, query) = split_origin(&origin);
        if is_suspicious_path(path) {
            return Err(d.error(None, 400)); // a rewrite must not produce a confusing path either
        }
        let method = edits.and_then(Edits::method).unwrap_or(method_bytes(&d.parts.req.method));
        let headers = edited_headers(edits, &d.parts.req);
        let view = RequestView { method, path, query, headers: &Fields(&headers) };
        let seen_req = Request { method: method_from(method), target, version: d.parts.req.version, headers: &headers };
        let base_ctx = ReqCtx { req: &seen_req, ..self.ctx };
        let edited_ctx;
        let ctx: &dyn uniproxy_acl::ctx::Ctx = match edits {
            Some(ed) => {
                edited_ctx = EditedCtx::new(&base_ctx, ed);
                &edited_ctx
            }
            None => &base_ctx,
        };
        let scratch = &mut self.scratch;
        let svc = &d.w.svc;
        let (mut passed_over, mut chosen) = (false, None);
        let usable = |id: RouteId| {
            // Before its condition, which may want a password that is only for the page.
            if let RouteRt::Stats(page) = &svc.routes[id.index()]
                && !page.takes(method, &origin)
            {
                return false;
            }
            if svc.route_conds[id.index()].as_ref().is_some_and(|c| !c.eval(ctx, scratch)) {
                return false;
            }
            let named = match &svc.routes[id.index()] {
                RouteRt::Use(by) => by.route(svc, ctx, scratch),
                _ => Some(id.index()),
            };
            // A name that no route has ends the search, as in HAProxy: it is for the last route.
            let Some(route) = named.or(svc.site_ext[d.site.index()].default_route) else { return true };
            let usable = takes_requests(svc, route, ctx, scratch);
            passed_over |= !usable;
            chosen = usable.then_some(route);
            usable
        };
        svc.router.route_usable(d.site, &view, usable);
        if self.ctx.undecided() {
            // A condition wants to know who the user is. Site request and switching rules are done.
            let all_ran = svc.site_rules[d.site.index()].switching.len();
            return Err(self.wait(self.password(), ResumeStage::Switching, all_ran));
        }
        match chosen {
            Some(route) => Ok(route),
            None => Err(d.error(None, if passed_over { 503 } else { 404 })),
        }
    }

    /// Lets a request go on, without its signature, if that is good for it.
    fn check_signature(&mut self, links: &Links, route: usize) -> Result<(), Halt> {
        let (d, edits) = (self.d, self.edits.as_ref());
        let headers = edited_headers(edits, &d.parts.req);
        let origin = split_target(edits.and_then(Edits::uri).unwrap_or(d.parts.req.target)).1;
        // The client as the rules have left it (`set-src`).
        let client = match edits {
            Some(edits) => EditedCtx::new(&self.ctx, edits).src(),
            None => self.ctx.src(),
        };
        let ruled_host = edits.and_then(Edits::request_headers).and(header(&headers, b"host"));
        let host = ruled_host.unwrap_or(d.target.host);
        let status = match links.check(&crate::signed::Asked { origin: &origin, host, headers: &headers, client: client.map(|c| c.ip()), now: unix_now() }) {
            Checked::Good { origin, without } => {
                drop(headers);
                let edits = self.edits.get_or_insert_with(Edits::default);
                edits.set_uri(origin);
                if let Some(name) = without {
                    edits.own_request_headers(&self.ctx);
                    let left = edits.request_headers().unwrap_or_default().iter().filter(|(n, _)| n.eq_ignore_ascii_case(b"cookie"));
                    let left = left.filter_map(|(n, value)| Some((n.clone(), without_cookie(value, &name)?))).collect();
                    edits.replace_fields(&["cookie".to_owned()], left);
                }
                // The route was chosen by a path with the signature in it. The one without it must not be
                // for a route that asks for more.
                if !links.is_in_path() || self.route().is_ok_and(|same| same == route) {
                    return Ok(());
                }
                403
            }
            Checked::Ended => 410,
            Checked::Bad => 403,
        };
        self.keep();
        let page = d.w.svc.errors.generated(Some(d.site.index()), status, &[], d.close);
        Err(match d.answer(Some(route), page, d.close) {
            Halt::Over(Over::Reply(own)) => Halt::Over(Over::Reply(OwnReply { denied: true, ..own })),
            other => other,
        })
    }

    /// What `app` is told about the request as the rules left it, of whose headers `kept` go on.
    fn asked(&mut self, app: &Arc<App>, kept: Option<&[usize]>, memo: &Memo) -> Option<Asked> {
        let (received, edits) = (&self.d.parts.req, self.edits.as_ref());
        let all = edited_headers(edits, received);
        let headers = kept.map(|keep| only(keep, &all)).unwrap_or(all);
        let req = Request {
            method: edits.and_then(Edits::method).map_or(received.method, method_from),
            target: edits.and_then(Edits::uri).unwrap_or(received.target),
            version: received.version,
            headers: &headers,
        };
        // The client as the rules left it, too (`set-src`, `set-dst`).
        let mut ends = Ends { client: self.ctx.conn.peer, local: self.ctx.conn.local };
        edits.iter().for_each(|e| ends.moved(e.client()));
        let ends = crate::client_conn::canonical_ends(ends);
        let conn = ConnInfo { peer: ends.client, local: ends.local, ..self.ctx.conn };
        let ctx = ReqCtx { conn, req: &req, ..self.ctx };
        app.asked(&ctx, self.d.conn.https(), memo.user.get().cloned(), &mut self.scratch)
    }

    /// `use_server`, `force_persist` and `ignore_persist` for this request.
    fn persistence(&mut self, route: usize, proxy: &ProxyRoute) -> Persistence {
        let pins = &self.d.w.svc.route_pins[route];
        if pins.say_nothing() {
            return Persistence { forced: proxy.persist, ..Persistence::default() };
        }
        self.seen(|ctx, scratch| {
            let by_rule = pins.force_persist.iter().any(|c| c.eval(ctx, scratch));
            let forced = proxy.persist || by_rule;
            let server = pins.use_server.iter().find_map(|(used, cond)| {
                if !cond.as_ref().is_none_or(|c| c.eval(ctx, scratch)) {
                    return None;
                }
                used.server(ctx, scratch).filter(|s| forced || s.takes_its_own()).map(|s| s.number())
            });
            Persistence {
                server,
                forced,
                force_persist: by_rule,
                ignored: pins.ignore_persist.iter().any(|c| c.eval(ctx, scratch)),
                ..Persistence::default()
            }
        })
    }
}

/// Whether the route is published (`unpublish backend`), or one of its `force_be_switch` holds.
fn takes_requests(svc: &HttpService, route: usize, ctx: &dyn uniproxy_acl::ctx::Ctx, scratch: &mut Scratch) -> bool {
    let Some(proxy) = svc.routes[route].proxy() else { return true };
    proxy.published.load(Ordering::Relaxed) || svc.route_pins[route].force_be_switch.iter().any(|c| c.eval(ctx, scratch))
}

impl UseRoute {
    /// The route that this one names for a request.
    fn route(&self, svc: &HttpService, ctx: &dyn uniproxy_acl::ctx::Ctx, scratch: &mut Scratch) -> Option<usize> {
        match self {
            UseRoute::Known(route) => Some(*route),
            UseRoute::Named(format) => {
                let mut name = Vec::new();
                format.render_raw(ctx, &RuleInfo(ctx), scratch, &mut name);
                svc.routes_for_requests.get(std::str::from_utf8(&name).ok()?).copied()
            }
        }
    }
}

struct Fields<'a, 'b>(&'a [Header<'b>]);

impl HeaderLookup for Fields<'_, '_> {
    fn any(&self, name: &[u8], ok: &mut dyn FnMut(&[u8]) -> bool) -> bool {
        self.0.iter().any(|h| h.name.eq_ignore_ascii_case(name) && ok(h.value))
    }
}
