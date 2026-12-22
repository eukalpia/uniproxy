//! What to do with a request: answer it here, or send it to a server and how.
//!
//! No I/O happens in this module. A request goes through three steps, each of which may end it
//! with a [`Halt`]: admission (limits and checks that need no rules), the `http-request` rules
//! with the choice of the route, and the [`Plan`] for the server. HTTP/2 requests take the
//! same path: their fields are turned into the same [`Request`] first.

mod admission;
mod plan;
mod rules;

use std::rc::Rc;
use std::sync::Arc;

use uniproxy_h1::{BodyKind, Header, Request, Version, connection_tokens};
use uniproxy_route::SiteId;
use uniproxy_rt as rt;

use crate::client_conn::ClientConn;
use crate::head::split_target;
use crate::reply::{self, Halt, ReqParts};
use crate::service::Worker;
use crate::stick::StickState;

pub(crate) use plan::{Persistence, Plan, unix_now, unix_now32};

/// How much of a body the rules see (HAProxy: what fits into its buffer).
pub(crate) const BODY_SEEN: usize = 16 * 1024;

/// A request body that has been announced and not read yet.
#[derive(Clone, Copy)]
pub(crate) struct Follows {
    pub framing: BodyKind,
    /// The client may wait for a `100 Continue` before it sends the body.
    pub waits: bool,
}

/// What has been settled about a request across rounds of [`decide`]: a password check leaves
/// the event loop and the request is then decided again. Nothing counted in the first round
/// may be counted twice.
#[derive(Default)]
pub(crate) struct Memo {
    /// Userlists already checked for this request: (name, user).
    auth: Vec<(String, Option<String>)>,
    /// The request's stick-table entries. Tracking an already tracked counter does nothing.
    stick: Option<StickState>,
    /// The body that follows an HTTP/1 head.
    pub(crate) follows: Option<Follows>,
    /// The beginning of the body (at most [`BODY_SEEN`] bytes), when the rules look at it.
    pub(crate) body: Option<Vec<u8>>,
    /// Who the request is from, when a trusted proxy passed it on.
    client: Option<Rc<ClientConn>>,
}

impl Memo {
    /// More rounds than any sane rule set needs; past it every check fails.
    const MAX_ROUNDS: usize = 16;

    /// Checks `header` against the userlist off the event loop and remembers the answer.
    pub(crate) async fn verify(&mut self, w: &Worker, list: String, header: Option<Vec<u8>>) {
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

    fn first_round(&self) -> bool {
        self.auth.is_empty() && self.body.is_none()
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
    parts: ReqParts<'a>,
}

impl Deciding<'_> {
    /// A response of the proxy to this request, after `http-after-response`.
    fn answer(&self, route: Option<usize>, bytes: Vec<u8>, close: bool) -> Halt {
        Halt::reply(reply::after_response(self.w, self.site.index(), route, &self.parts.ctx(), bytes, close), close)
    }

    /// The site's error page for `status`; the connection ends.
    fn error(&self, route: Option<usize>, status: u16) -> Halt {
        self.answer(route, self.w.svc.errors.generated(Some(self.site.index()), status, &[], true), true)
    }
}

/// An error before the request is known to belong to a site.
pub(crate) fn error(w: &Worker, status: u16) -> Halt {
    Halt::reply(w.svc.errors.generated(None, status, &[], true), true)
}

/// Decides one request. Everything borrowed from the request's buffer is owned by the result.
pub(crate) fn decide(w: &Worker, conn: &Rc<ClientConn>, req: &Request<'_, '_>, body: BodyKind, memo: &mut Memo) -> Result<Plan, Halt> {
    let client = memo.client.get_or_insert_with(|| conn.of_request(req.headers, &w.svc.trusted_proxies)).clone();
    let conn = &client;
    let target = Target::of(req);
    let close = connection_tokens(req.headers).close || req.version == Version::Http10;
    let site = admission::site(w, conn, req, &target, close)?;
    let ext = &w.svc.site_ext[site.index()];
    let mut parts = ReqParts {
        conn,
        req: *req,
        thread: w.thread_index,
        unique: None,
        caps: crate::site_opts::capture_all(req.headers, &ext.captures.request),
    };
    parts.unique = ext.unique_id.as_ref().map(|u| crate::site_opts::render_unique_id(u, &parts.ctx()));
    let close = close || ext.options.connection == uniproxy_config::model::ConnMode::Close;
    let d = Deciding { w, conn, target, body, site, close, parts };
    admission::admit(&d, memo.first_round())?;
    if ext.rules_see_body && body != BodyKind::None && memo.body.is_none() {
        return Err(Halt::NeedBody);
    }
    if !w.svc.stick_tables.is_empty() && memo.stick.is_none() {
        let now_ms = rt::now().saturating_duration_since(w.svc.epoch).as_millis() as u64;
        memo.stick = Some(StickState::new(Arc::clone(&w.svc.stick_tables), now_ms));
    }
    let decided = rules::run(&d, memo)?;
    plan::make(&d, decided, memo)
}
