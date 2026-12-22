//! The `http-request` rules (the site's, then the route's) and the choice of the route
//! between them: the site's rules may rewrite what the route is chosen by.

use std::borrow::Cow;
use std::cell::RefCell;

use uniproxy_acl::conv::Scratch;
use uniproxy_h1::{Header, Request};
use uniproxy_route::{HeaderLookup, RequestView, is_suspicious_path};
use uniproxy_rules::{Edits, RuleSet, Verdict};

use super::plan::Persistence;
use super::{Deciding, Memo, header};
use crate::ctx::{AuthCtx, Counters, Identity, ReqCtx};
use crate::head::{method_bytes, split_target};
use crate::reply::{self, Halt};
use crate::service::{ProxyRoute, RouteRt};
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
}

impl Decided {
    /// The request's headers after the rules.
    pub(super) fn headers<'h>(&'h self, req: &Request<'h, 'h>) -> Cow<'h, [Header<'h>]> {
        let all = edited_headers(self.edits.as_ref(), req);
        match &self.kept {
            Some(keep) => Cow::Owned(keep.iter().map(|&i| all[i]).collect()),
            None => all,
        }
    }
}

fn edited_headers<'h>(edits: Option<&'h Edits>, req: &Request<'h, 'h>) -> Cow<'h, [Header<'h>]> {
    match edits.and_then(Edits::request_headers) {
        Some(list) => Cow::Owned(list.iter().map(|(n, v)| Header { name: n, value: v }).collect()),
        None => Cow::Borrowed(req.headers),
    }
}

/// One evaluation of the request rules.
struct Eval<'a> {
    d: &'a Deciding<'a>,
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
        pending: RefCell::new(None),
    };
    let ctx = ReqCtx {
        txn: d.parts.txn.as_deref(),
        conn: d.conn.info(),
        req: &d.parts.req,
        auth: (!svc.userlists.is_empty()).then_some(&auth),
        h2: d.conn.h2,
        counters: Counters { thread: d.w.thread_index, pool: None },
        id: Identity { unique: d.parts.unique.as_deref(), caps: &d.parts.caps },
        body: memo.body.as_deref(),
    };
    let mut e = Eval { d, ctx, auth: &auth, edits: None, scratch: Scratch::default() };
    e.rules(&svc.site_rules[d.site.index()].req, None)?;
    let route = e.route()?;
    let proxy = match &svc.routes[route] {
        RouteRt::Proxy(p) => Some(p),
        RouteRt::Redirect { .. } => None,
    };
    e.ctx.counters.pool = proxy.map(|p| &*p.pool);
    e.rules(&svc.route_rules[route].0, Some(route))?;
    // After the rules, as HAProxy evaluates it.
    let policy = svc.site_ext[d.site.index()].options.restrict_req_hdr_names;
    let kept = match crate::site_opts::restrict(policy, &edited_headers(e.edits.as_ref(), &d.parts.req)) {
        Restricted::Pass => None,
        Restricted::Keep(keep) => Some(keep),
        Restricted::Reject => return Err(d.error(Some(route), 403)),
    };
    let persistence = proxy.map(|p| e.persistence(route, p)).unwrap_or_default();
    if let (Some(t), Some(edits)) = (&d.parts.txn, &e.edits) {
        t.keep(edits);
    }
    Ok(Decided { route, edits: e.edits, kept, persistence })
}

impl Eval<'_> {
    fn rules(&mut self, set: &RuleSet, route: Option<usize>) -> Result<(), Halt> {
        if set.is_empty() {
            return Ok(());
        }
        let verdict = set.eval(&self.ctx, &mut self.scratch, self.edits.get_or_insert_with(Edits::default));
        if let Some(list) = self.auth.pending.borrow_mut().take() {
            return Err(Halt::Verify { list, header: self.auth.header.map(<[u8]>::to_vec) });
        }
        let Verdict::Respond(r) = verdict else { return Ok(()) };
        if let Some(t) = self.ctx.txn {
            self.edits.iter().for_each(|e| t.keep(e));
            if r.refusal {
                t.stick.refused();
            }
        }
        let bytes = reply::rule_reply(self.d.w, self.d.site.index(), &r, self.d.close);
        Err(match self.d.answer(route, bytes, self.d.close) {
            Halt::Reply { bytes, close, .. } => Halt::Reply { bytes, close, delay: r.delay },
            other => other,
        })
    }

    /// The route for the request as the site's rules left it.
    fn route(&self) -> Result<usize, Halt> {
        let (d, edits) = (self.d, self.edits.as_ref());
        let target = edits.and_then(Edits::uri).unwrap_or(d.parts.req.target);
        let origin = split_target(target).1;
        let (path, query) = match origin.iter().position(|&b| b == b'?') {
            Some(i) => (&origin[..i], &origin[i + 1..]),
            None => (origin, &b""[..]),
        };
        if is_suspicious_path(path) {
            return Err(d.error(None, 400)); // a rewrite must not produce a confusing path either
        }
        let method = edits.and_then(Edits::method).unwrap_or(method_bytes(&d.parts.req.method));
        let headers = edited_headers(edits, &d.parts.req);
        let view = RequestView { method, path, query, headers: &Fields(&headers) };
        d.w.svc.router.route(d.site, &view).map(|r| r.index()).ok_or_else(|| d.error(None, 404))
    }

    /// `use_server`, `force_persist` and `ignore_persist` for this request.
    fn persistence(&mut self, route: usize, proxy: &ProxyRoute) -> Persistence {
        let pins = &self.d.w.svc.route_pins[route];
        let (ctx, scratch) = (&self.ctx, &mut self.scratch);
        let server = pins.use_server.iter().find_map(|(index, cond)| {
            let on = cond.as_ref().is_none_or(|c| c.eval(ctx, scratch));
            let usable = proxy
                .pool
                .servers()
                .get(*index)
                .is_some_and(|s| s.is_up() && s.admin_state() != uniproxy_core::lb::AdminState::Maint && s.weight() > 0);
            (on && usable).then_some(*index)
        });
        Persistence {
            server,
            forced: proxy.persist || pins.force_persist.iter().any(|c| c.eval(ctx, scratch)),
            ignored: pins.ignore_persist.iter().any(|c| c.eval(ctx, scratch)),
            cookie: None,
        }
    }
}

struct Fields<'a, 'b>(&'a [Header<'b>]);

impl HeaderLookup for Fields<'_, '_> {
    fn get(&self, name: &[u8]) -> Option<&[u8]> {
        header(self.0, name)
    }
}
