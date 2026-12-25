//! What to do with a request: answer it here, or send it to a server and how.
//!
//! Deciding does no I/O. A request goes through three steps, each of which may end it with a
//! [`Halt`]: admission (limits and checks that need no rules), the `http-request` rules with
//! the choice of the route, and the [`Plan`] for the server. HTTP/2 requests take the same
//! path: their fields are turned into the same [`Request`] first. When a step needs something
//! that is not here yet, [`settle`] waits for it, and the request is decided again.

mod admission;
mod crt_identity;
mod plan;
mod rules;
mod settle;

use std::cell::{Cell, OnceCell};
use std::rc::Rc;
use std::time::Duration;

use uniproxy_h1::{BodyKind, Header, Request, Version, connection_tokens};
use uniproxy_route::SiteId;
use uniproxy_rules::ClientEdits;

use crate::client_conn::ClientConn;
use crate::exchange::Exchange;
use crate::head::split_target;
use crate::place::Place;
use crate::reply::{self, Halt, Over, OwnReply, ReqParts, Resume};
use crate::service::Worker;
use crate::timeline::Arrival;
use crate::txn::Txn;

pub(crate) use plan::{Persistence, Plan, Times, takes_up, unix_now, unix_now32};
pub(crate) use settle::{Broken, Waiting, settle};

/// How much of a body the rules that look at it wait for (HAProxy: what fits into its buffer).
pub(crate) const BODY_SEEN: usize = 16 * 1024;

/// A request body that has been announced and not read yet.
#[derive(Clone, Copy)]
pub(crate) struct Follows {
    pub framing: BodyKind,
    /// The client may wait for a `100 Continue` before it sends the body.
    pub waits: bool,
}

/// What has been settled about a request across rounds of [`decide`]. Nothing counted in the
/// first round may be counted twice.
pub(crate) struct Memo {
    came: Arrival,
    /// Userlists already checked for this request: (name, user).
    auth: Vec<(String, Option<String>)>,
    /// The user whose password was right, whichever rule asked.
    user: OnceCell<String>,
    /// What the rules keep. Tracking an already tracked counter does nothing.
    txn: Option<Rc<Txn>>,
    /// The body that follows an HTTP/1 head.
    pub(crate) follows: Option<Follows>,
    /// What had arrived of the body when the rules last waited for it.
    body: Option<Vec<u8>>,
    /// The most of it that has been waited for, and the longest wait that was in vain.
    sought: usize,
    in_vain: Duration,
    /// Who the request is from: another than its connection says when a trusted proxy passed it on,
    /// or when a rule says so.
    client: Option<Rc<ClientConn>>,
    /// What the rules want done to the client.
    moved: Cell<ClientEdits>,
    /// The site it is for, as soon as that is known.
    pub(crate) site: Option<SiteId>,
    /// Where the rules stopped to wait, to go on from there.
    resume: Option<Box<Resume>>,
    /// The protocol can send a file without an exchange.
    pub(crate) quick: bool,
}

impl Memo {
    pub(crate) fn new(came: Arrival) -> Memo {
        Memo {
            came,
            auth: Vec::new(),
            user: OnceCell::new(),
            txn: None,
            follows: None,
            body: None,
            sought: 0,
            in_vain: Duration::ZERO,
            client: None,
            moved: Cell::default(),
            site: None,
            resume: None,
            quick: false,
        }
    }

    /// More rounds than any sane rule set needs; past it every check fails.
    const MAX_ROUNDS: usize = 16;

    /// Checks `header` against the userlist off the event loop and remembers the answer.
    async fn verify(&mut self, w: &Worker, list: String, header: Option<Vec<u8>>) {
        let user = match w.svc.userlists.get(&list) {
            Some(ul) if self.auth.len() < Memo::MAX_ROUNDS => crate::authpool::verify(ul.clone(), header).await,
            _ => None,
        };
        self.auth.push((list, user));
    }

    /// Who the request is from, once it has been decided; `conn` is its connection.
    pub(crate) fn client<'c>(&'c self, conn: &'c Rc<ClientConn>) -> &'c Rc<ClientConn> {
        self.client.as_ref().unwrap_or(conn)
    }

    /// What the rules on the request have kept.
    pub(crate) fn txn(&self) -> Option<&Txn> {
        self.txn.as_deref()
    }

    fn first_round(&self) -> bool {
        self.auth.is_empty() && self.body.is_none() && self.resume.is_none()
    }
}

/// The request target, taken apart.
struct Target<'a> {
    /// The authority of an absolute-form target.
    authority: Option<&'a [u8]>,
    /// The host the request is for: the target's authority, else the `Host` field.
    host: &'a [u8],
    /// Path and query.
    origin: &'a [u8],
    path: &'a [u8],
}

impl<'a> Target<'a> {
    fn of(req: &Request<'a, 'a>) -> Target<'a> {
        let (authority, origin) = split_target(req.target);
        let host = authority.or_else(|| header(req.headers, b"host")).unwrap_or(b"");
        let path = origin.iter().position(|&b| b == b'?').map_or(origin, |i| &origin[..i]);
        Target { authority, host, origin, path }
    }
}

/// The first value of field `name`.
fn header<'a>(headers: &[Header<'a>], name: &[u8]) -> Option<&'a [u8]> {
    headers.iter().find(|h| h.name.eq_ignore_ascii_case(name)).map(|h| h.value)
}

/// A request for a known site, while it is being decided.
struct Deciding<'a> {
    w: &'a Worker,
    conn: &'a Rc<ClientConn>,
    target: Target<'a>,
    body: BodyKind,
    site: SiteId,
    /// The client connection ends after the response.
    close: bool,
    /// See [`Memo::quick`].
    quick: bool,
    parts: ReqParts<'a>,
}

impl Deciding<'_> {
    /// A response of the proxy to this request, after `http-after-response`.
    fn answer(&self, route: Option<usize>, bytes: Vec<u8>, close: bool) -> Halt {
        Halt::reply(self.after(route, bytes, close), close)
    }

    /// `bytes`, a response of the proxy to this request, after `http-after-response`.
    fn after(&self, route: Option<usize>, bytes: Vec<u8>, close: bool) -> Vec<u8> {
        let mut ctx = self.parts.ctx();
        ctx.place.route = route;
        let mut ex = Exchange::new(0);
        ex.answered(&bytes);
        reply::after_response(&ctx, &ex, bytes, close)
    }

    /// The site's error page for `status`; the connection ends.
    fn error(&self, route: Option<usize>, status: u16) -> Halt {
        self.answer(route, self.w.svc.errors.generated(Some(self.site.index()), status, &[], true), true)
    }
}

/// An error before the request is known to belong to a site; the connection ends.
pub(crate) fn error(w: &Worker, status: u16) -> Halt {
    Halt::Over(Over::Reply(own_error(w, status)))
}

fn own_error(w: &Worker, status: u16) -> OwnReply {
    OwnReply::of(w.svc.errors.generated(None, status, &[], true), true)
}

/// Decides one request. Everything borrowed from the request's buffer is owned by the result.
pub(crate) fn decide(w: &Worker, conn: &Rc<ClientConn>, req: &Request<'_, '_>, body: BodyKind, memo: &mut Memo) -> Result<Plan, Halt> {
    let client = memo.client.get_or_insert_with(|| conn.of_request(req.headers, &w.svc.trusted_proxies)).clone();
    let conn = &client;
    let target = Target::of(req);
    let close = connection_tokens(req.headers).close || req.version == Version::Http10;
    let site = admission::site(w, conn, req, &target, close)?;
    memo.site = Some(site);
    let ext = &w.svc.site_ext[site.index()];
    if w.svc.keeps_state && memo.txn.is_none() {
        let txn = Txn::new(&w.svc, conn);
        txn.capture(false, &ext.captures[0], req.headers);
        memo.txn = Some(Rc::new(txn));
    }
    let parts = ReqParts {
        conn,
        came: memo.came,
        req: *req,
        place: Place { w, tls: conn.tls.is_some(), site: Some(site.index()), route: None },
        txn: memo.txn.clone(),
    };
    if let (Some(u), Some(txn)) = (&ext.unique_id, &parts.txn) {
        txn.identify(|| crate::site_opts::render_unique_id(u, &parts.ctx()));
    }
    let close = close || ext.options.connection == uniproxy_config::model::ConnMode::Close;
    let d = Deciding { w, conn, target, body, site, close, quick: memo.quick, parts };
    admission::admit(&d, memo.first_round())?;
    if body != BodyKind::None
        && memo.sought < BODY_SEEN
        && let Some(why) = ext.body.wait(w.svc.opts.head_timeout)
    {
        return Err(Halt::Wait { why, resume: None });
    }
    let decided = rules::run(&d, memo);
    let moved = conn.after(&memo.moved.take());
    let Some(conn) = &moved else { return plan::make(&d, decided?) };
    memo.client = Some(conn.clone());
    plan::make(&Deciding { conn, parts: ReqParts { conn, ..d.parts }, ..d }, decided?)
}
