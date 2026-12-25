//! The `http-request` rules (the site's, then the route's) and the choice of the route
//! between them: the site's rules may rewrite what the route is chosen by.

use std::borrow::Cow;
use std::cell::RefCell;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::Ctx as _;
use uniproxy_config::model::RestrictHdrNames;
use uniproxy_core::greeting::Ends;
use uniproxy_core::pace::Pace;
use uniproxy_h1::{BodyKind, Header, Request};
use uniproxy_rt::Parting;
use uniproxy_route::{HeaderLookup, RequestView, RouteId, is_suspicious_path};
use uniproxy_rules::{Edits, RuleSet, Suspend, Verdict};

use super::plan::Persistence;
use crate::stick::Sticking;
use super::{BODY_SEEN, Deciding, Memo, header};
use crate::ctx::{AuthCtx, ConnInfo, ReqCtx};
use crate::fastcgi::{App, Asked};
use crate::head::{method_bytes, method_from, split_target};
use crate::reply::{self, Halt, Over, OwnReply, Resume, Wait};
use crate::service::{HttpService, ProxyRoute, RouteRt};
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

/// The path and the query of a request target.
fn split_path(target: &[u8]) -> (&[u8], &[u8]) {
    let origin = split_target(target).1;
    match origin.iter().position(|&b| b == b'?') {
        Some(i) => (&origin[..i], &origin[i + 1..]),
        None => (origin, b""),
    }
}

/// One evaluation of the request rules.
struct Eval<'a> {
    d: &'a Deciding<'a>,
    memo: &'a Memo,
    ctx: ReqCtx<'a>,
    auth: &'a AuthCtx<'a>,
    edits: Option<Edits>,
    scratch: Scratch,
}

pub(super) fn run(d: &Deciding<'_>, memo: &Memo) -> Result<Decided, Halt> {
    let svc = &d.w.svc;
    let auth = AuthCtx {
        lists: &svc.userlists,
        header: header(d.parts.req.headers, b"authorization"),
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
    let (site_from, route_from) = match &memo.resume {
        None => (Some(0), 0),
        Some(r) => {
            e.edits = Some(r.edits.clone());
            if r.in_route { (None, r.next) } else { (Some(r.next), 0) }
        }
    };
    e.rules(&svc.site_rules[d.site.index()].req, None, site_from)?;
    let route = e.route()?;
    let proxy = match &svc.routes[route] {
        RouteRt::Proxy(p) => Some(p),
        RouteRt::Redirect { .. } => None,
    };
    e.ctx.place.route = Some(route);
    e.rules(&svc.route_rules[route].0, Some(route), Some(route_from))?;
    e.keep();
    // The rules of the route may have made a confusing path out of a clear one.
    if e.edits.as_ref().and_then(Edits::uri).is_some_and(|u| is_suspicious_path(split_path(u).0)) {
        return Err(d.error(Some(route), 400));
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
    if app.is_some() && d.body == BodyKind::Chunked && memo.body.is_none() {
        // The application is told the size of the body, which is known when all of it is here.
        return Err(e.wait(Wait::Body { enough: BODY_SEEN, time: svc.opts.head_timeout }, true, all_ran));
    }
    let persistence = proxy.map(|p| e.persistence(route, p)).unwrap_or_default();
    let fastcgi = app.map(|app| e.asked(app, kept.as_deref(), memo));
    if e.ctx.undecided() {
        return Err(e.wait(e.password(), true, all_ran));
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
    fn rules(&mut self, set: &RuleSet, route: Option<usize>, from: Option<usize>) -> Result<(), Halt> {
        let Some(from) = from.filter(|_| !set.is_empty()) else {
            return Ok(());
        };
        let verdict = set.eval_from(&self.ctx, &mut self.scratch, self.edits.get_or_insert_with(Edits::default), from);
        if let Some(how) = self.edits.as_ref().and_then(Edits::suspended) {
            let why = match how {
                Suspend::Pause(time) => Wait::Time(time),
                Suspend::Body { time, enough } => Wait::Body { enough, time },
                Suspend::Answer => self.password(),
            };
            let next = self.edits.as_ref().map_or(0, Edits::resume_at);
            return Err(self.wait(why, route.is_some(), next));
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
    fn password(&self) -> Wait {
        let list = self.auth.pending.borrow_mut().take().unwrap_or_default();
        Wait::Password { list, header: self.auth.header.map(<[u8]>::to_vec) }
    }

    /// Stops here until `why` is over. The rules go on with rule `next` of the list.
    fn wait(&mut self, why: Wait, in_route: bool, next: usize) -> Halt {
        let edits = self.edits.take().unwrap_or_default();
        Halt::Wait { why, resume: Some(Box::new(Resume { in_route, next, edits })) }
    }

    /// Calls `f` with the request as the rules have left it, and the scratch space of the rules. The
    /// conditions that are evaluated after the rules (`use_server`, `stick`, ...) must see what goes
    /// to the server, not what the client sent.
    fn seen<R>(&mut self, f: impl FnOnce(&ReqCtx<'_>, &mut Scratch) -> R) -> R {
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
        let (path, query) = split_path(target);
        if is_suspicious_path(path) {
            return Err(d.error(None, 400)); // a rewrite must not produce a confusing path either
        }
        let method = edits.and_then(Edits::method).unwrap_or(method_bytes(&d.parts.req.method));
        let headers = edited_headers(edits, &d.parts.req);
        let view = RequestView { method, path, query, headers: &Fields(&headers) };
        let seen_req = Request { method: method_from(method), target, version: d.parts.req.version, headers: &headers };
        let ctx = ReqCtx { req: &seen_req, ..self.ctx };
        let scratch = &mut self.scratch;
        let mut passed_over = false;
        let usable = |id| {
            let usable = takes_requests(&d.w.svc, id, &ctx, scratch);
            passed_over |= !usable;
            usable
        };
        match d.w.svc.router.route_usable(d.site, &view, usable) {
            Some(route) => Ok(route.index()),
            None => Err(d.error(None, if passed_over { 503 } else { 404 })),
        }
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
        let conn = ConnInfo { peer: ends.client, local: ends.local, ..self.ctx.conn };
        let ctx = ReqCtx { conn, req: &req, ..self.ctx };
        app.asked(&ctx, self.d.conn.https(), memo.user.get().cloned(), &mut self.scratch)
    }

    /// `use_server`, `force_persist` and `ignore_persist` for this request.
    fn persistence(&mut self, route: usize, proxy: &ProxyRoute) -> Persistence {
        let pins = &self.d.w.svc.route_pins[route];
        if pins.say_nothing() {
            return Persistence { server: None, forced: proxy.persist, ignored: false, cookie: None };
        }
        self.seen(|ctx, scratch| {
            let forced = proxy.persist || pins.force_persist.iter().any(|c| c.eval(ctx, scratch));
            let server = pins.use_server.iter().find_map(|(server, cond)| {
                let on = cond.as_ref().is_none_or(|c| c.eval(ctx, scratch));
                (on && (forced || server.takes_its_own())).then(|| server.number())
            });
            Persistence {
                server,
                forced,
                ignored: pins.ignore_persist.iter().any(|c| c.eval(ctx, scratch)),
                cookie: None,
            }
        })
    }
}

/// Whether the route is published (`unpublish backend`), or one of its `force_be_switch` holds.
fn takes_requests(svc: &HttpService, id: RouteId, ctx: &ReqCtx<'_>, scratch: &mut Scratch) -> bool {
    match &svc.routes[id.index()] {
        RouteRt::Redirect { .. } => true,
        RouteRt::Proxy(route) => {
            route.published.load(Ordering::Relaxed) || svc.route_pins[id.index()].force_be_switch.iter().any(|c| c.eval(ctx, scratch))
        }
    }
}

struct Fields<'a, 'b>(&'a [Header<'b>]);

impl HeaderLookup for Fields<'_, '_> {
    fn any(&self, name: &[u8], ok: &mut dyn FnMut(&[u8]) -> bool) -> bool {
        self.0.iter().any(|h| h.name.eq_ignore_ascii_case(name) && ok(h.value))
    }
}
