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
mod purge;
mod rules;
mod settle;
mod statistics;

use std::borrow::Cow;
use std::cell::{Cell, OnceCell};
use std::rc::Rc;
use std::time::Duration;

use uniproxy_core::greeting::Unfinished;
use uniproxy_h1::{BodyKind, ConnFlags, Header, Request, Version};
use uniproxy_route::SiteId;
use uniproxy_rules::ClientEdits;

use crate::client_conn::ClientConn;
use crate::exchange::Exchange;
use crate::forward_auth::Refusal;
use crate::head::split_target;
use crate::place::{Place, is_for_proxy};
use crate::reply::{self, Halt, Over, OwnReply, ReqParts, Resume, Wait};
use crate::service::Worker;
use crate::ssi::Inner;
use crate::stats_page::Answer;
use crate::timeline::Arrival;
use crate::trace::Traced;
use crate::txn::Txn;

pub(crate) use admission::host_without_port;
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
    /// `100 Continue` was already sent to the client while waiting for its body.
    pub(crate) sent_continue: bool,
    /// A wait during [`settle`] failed with this status; render the site's error page with it.
    pub(crate) refused: Option<u16>,
    /// What the services of `forward_auth` have said.
    pub(crate) vouched: Vouched,
    /// The statistics page that was asked for, or what has become of an action.
    pub(crate) statistics: Option<Answer>,
    /// The request is for an include (`ssi`).
    inner: Option<Inner>,
}

/// Whether a request may go on, as far as `forward_auth` goes.
pub(crate) enum Vouched {
    /// So many services have been asked, and all have said yes.
    By(usize),
    /// The client gets this instead.
    No(Box<Refusal>),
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
            sent_continue: false,
            refused: None,
            vouched: Vouched::By(0),
            statistics: None,
            inner: None,
        }
    }

    pub(crate) fn for_include(came: Arrival, inner: Inner) -> Memo {
        Memo { inner: Some(inner), ..Memo::new(came) }
    }

    /// More rounds than any sane rule set needs; past it every check fails.
    const MAX_ROUNDS: usize = 16;

    /// Checks `header` against the userlist off the event loop and remembers the answer.
    /// Returns `false` when the pool is overloaded so the caller can answer 503.
    pub(super) async fn verify(&mut self, w: &Worker, list: String, header: Option<Vec<u8>>) -> bool {
        let client = self.client_ip();
        let outcome = match w.svc.userlists.get(&list) {
            Some(ul) if self.auth.len() < Memo::MAX_ROUNDS => crate::authpool::verify(ul.clone(), header, client).await,
            _ => crate::authpool::Outcome::Wrong,
        };
        match outcome {
            crate::authpool::Outcome::User(u) => {
                self.auth.push((list, Some(u)));
                true
            }
            crate::authpool::Outcome::Wrong => {
                self.auth.push((list, None));
                true
            }
            crate::authpool::Outcome::Overloaded => false,
        }
    }

    pub(super) fn client_ip(&self) -> Option<std::net::IpAddr> {
        self.client.as_ref().and_then(|c| c.peer.ip())
    }

    /// Who the request is from, once it has been decided; `conn` is its connection.
    pub(crate) fn client<'c>(&'c self, conn: &'c Rc<ClientConn>) -> &'c Rc<ClientConn> {
        self.client.as_ref().unwrap_or(conn)
    }

    /// The handshake of its client, if that is not over yet.
    fn pending(&self) -> Option<Rc<dyn Unfinished>> {
        self.client.as_ref()?.pending().cloned()
    }

    /// What the rules on the request have kept.
    pub(crate) fn txn(&self) -> Option<&Txn> {
        self.txn.as_deref()
    }

    /// The wait of a rule has failed the request, or that of `what`.
    fn waited_in_vain(&self, what: &str) {
        let Some(txn) = self.txn() else { return };
        match self.resume.as_ref().and_then(|r| r.rule.as_deref()) {
            Some(rule) => txn.held_by(rule.to_string()),
            None if !what.is_empty() => txn.held_by(what.to_owned()),
            None => {}
        }
    }

    fn first_round(&self) -> bool {
        self.auth.is_empty() && self.body.is_none() && self.resume.is_none()
    }
}

/// What every request is asked about some of its fields, found in one pass over them.
#[derive(Default)]
struct Glance {
    connection: ConnFlags,
    /// How many `Authorization` fields there are, and how many `Proxy-Authorization`.
    credentials: [usize; 2],
    /// They, or those for a proxy, prove who the connection is ([`crate::head::proves_connection`]).
    proves_connection: bool,
    has_expect: bool,
    has_te: bool,
}

impl Glance {
    fn at(headers: &[Header<'_>]) -> Glance {
        let mut seen = Glance::default();
        for h in headers {
            // (The length alone tells most of them apart.)
            match h.name.len() {
                2 if h.name.eq_ignore_ascii_case(b"te") => seen.has_te = true,
                6 if h.name.eq_ignore_ascii_case(b"expect") => seen.has_expect = true,
                10 if h.name.eq_ignore_ascii_case(b"connection") => seen.connection.add(h.value),
                13 if h.name.eq_ignore_ascii_case(b"authorization") => {
                    seen.credentials[0] += 1;
                    seen.proves_connection |= crate::head::proves_connection(h.value);
                }
                19 if h.name.eq_ignore_ascii_case(b"proxy-authorization") => {
                    seen.credentials[1] += 1;
                    seen.proves_connection |= crate::head::proves_connection(h.value);
                }
                _ => {}
            }
        }
        seen
    }
}

/// The request target, taken apart.
struct Target<'a> {
    /// The authority of an absolute-form target.
    authority: Option<&'a [u8]>,
    /// The host the request is for: the target's authority, else the `Host` field.
    host: &'a [u8],
    /// Path and query.
    origin: Cow<'a, [u8]>,
    path_len: usize,
}

impl<'a> Target<'a> {
    fn of(req: &Request<'a, 'a>) -> Target<'a> {
        let (authority, origin) = split_target(req.target);
        let host = authority.or_else(|| header(req.headers, b"host")).unwrap_or(b"");
        let path_len = origin.iter().position(|&b| b == b'?').unwrap_or(origin.len());
        Target { authority, host, origin, path_len }
    }

    fn path(&self) -> &[u8] {
        &self.origin[..self.path_len]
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
    /// See [`Memo::sent_continue`].
    sent_continue: bool,
    /// See [`Memo::inner`].
    inner: Option<&'a Inner>,
    /// Of the fields as received.
    seen: Glance,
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

    /// The answer of the service that has not let the request go on.
    fn refuse(&self, route: Option<usize>, by: &Refusal) -> Halt {
        let fields = by.fields.iter().map(|(name, value)| (name.as_slice(), value.as_slice()));
        let bytes = reply::serialize(by.status, &by.reason, fields, &by.body, self.close);
        Halt::Over(Over::Reply(OwnReply { denied: true, ..OwnReply::of(self.after(route, bytes, self.close), self.close) }))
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
    let direct = conn;
    let client = memo.client.get_or_insert_with(|| conn.of_request(req.headers, &w.svc.trusted_proxies)).clone();
    let conn = &client;
    if conn.pending().is_some() && !crate::early::may_be_repeated(req, body) {
        return Err(Halt::Wait { why: Wait::Handshake, resume: None });
    }
    let target = Target::of(req);
    let seen = Glance::at(req.headers);
    let close = seen.connection.close || req.version == Version::Http10;
    let site = admission::site(w, conn, req, &target, close)?;
    memo.site = Some(site);
    let ext = &w.svc.site_ext[site.index()];
    let stripped = if seen.connection.others { crate::head::strip_client_connection_fields(req.headers) } else { None };
    let cleaned = match &stripped {
        Some(headers) => Request { headers, ..*req },
        None => *req,
    };
    if (w.svc.keeps_state || w.svc.tracing.is_some()) && memo.txn.is_none() {
        let trace = w.svc.tracing.as_ref().and_then(|tracer| {
            // (The word about the trace is of who has sent it, not of whom it speaks for.)
            Traced::begin(tracer, site.index(), &cleaned, conn, w.svc.trusted_proxies.has(direct.peer))
        });
        if w.svc.keeps_state || trace.is_some() {
            let mut txn = Txn::new(&w.svc, conn);
            txn.trace = trace.map(Box::new);
            txn.capture(false, &ext.captures[0], cleaned.headers);
            memo.txn = Some(Rc::new(txn));
        }
    }
    let parts = ReqParts {
        conn,
        came: memo.came,
        req: cleaned,
        place: Place { w, front: conn.front, site: Some(site.index()), route: None, as_proxy: ext.options.proxy_headers && is_for_proxy(req.target) },
        txn: memo.txn.clone(),
    };
    if let (Some(u), Some(txn)) = (&ext.unique_id, &parts.txn) {
        txn.identify(|| crate::site_opts::render_unique_id(u, &parts.ctx()));
    }
    let ends_as_proxy = parts.place.as_proxy && {
        let mut asked = ConnFlags::default();
        req.headers.iter().filter(|h| h.name.eq_ignore_ascii_case(b"proxy-connection")).for_each(|h| asked.add(h.value));
        asked.close
    };
    let close = close || ends_as_proxy || ext.options.connection == uniproxy_config::model::ConnMode::Close;
    let inner = memo.inner.clone();
    let d = Deciding { w, conn, target, body, site, close, quick: memo.quick, sent_continue: memo.sent_continue, inner: inner.as_ref(), seen, parts };
    if let Some(status) = memo.refused {
        return Err(d.error(memo.resume.as_ref().and_then(|r| r.route()), status));
    }
    if let Vouched::No(refusal) = &memo.vouched {
        return Err(d.refuse(memo.resume.as_ref().and_then(|r| r.route()), refusal));
    }
    // (The client has sent one request, however much there is in the page.)
    admission::admit(&d, memo.first_round() && d.inner.is_none())?;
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
