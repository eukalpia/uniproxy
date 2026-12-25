//! Requests that are in our hands whole: asking servers until one answers (HAProxy `retries`,
//! `retry-on`).

use std::pin::pin;

use uniproxy_buf::Buf;
use uniproxy_h1::{Status, parse_response};
use uniproxy_rt::{self as rt, AsyncStream as _};

use super::acquire::{Acquired, Choice, Kept, Tries};
use super::respond::{Answered, Asked, respond};
use super::{Caller, Exchange, Fail, From, Outlet, Request};
use crate::decide::Plan;
use crate::fields::Room;
use crate::io::{BodyError, HeadError, read_head, send};
use crate::reply::{Pages, status_of};
use crate::server_conn::is_refusal;
use crate::service::{ProxyRoute, Worker};

/// Why one attempt gave no response.
enum Miss {
    /// The request could not be sent, or the server closed before it.
    NotSent,
    /// The server closed the connection without an answer.
    Empty,
    /// The server has not looked at the request, and says so (HTTP/2).
    Refused,
    Timeout,
    /// Not a retryable failure.
    Final(Fail),
}

/// How often a server may refuse one request before that is the answer. A refusal is not a
/// failure: the server is going away, or has enough to do on that connection.
const REFUSALS: u32 = 3;

/// The client has left while the server was at work for it.
pub(super) const LEFT: Fail = Fail::Answer(400, "CH");

/// The response head of one attempt.
struct GotHead {
    buf: Option<Buf>,
    len: usize,
}

/// Runs the exchange. Returns whether the client connection stays usable.
pub(super) async fn run<O: Outlet>(
    to: &mut Caller<'_, O>,
    request: &Request,
    plan: &mut Plan,
    route: &ProxyRoute,
    from: From<'_>,
    pages: Pages<'_>,
    ex: &mut Exchange,
) -> Result<bool, Fail> {
    let (conn, GotHead { buf, len }) = ask(to, request, plan, route, from, pages, ex).await?;
    let answered = Answered { conn: &conn, client: from.peer, session: from.session, buf, head_len: len, asked: Asked::Whole, idle: plan.times.towards_client(), pace: &request.pace };
    let passed = respond(to, plan, route, answered, pages, ex).await;
    ex.moved(&conn.server);
    conn.observe(&passed);
    let passed = passed?;
    if passed.server_clean {
        conn.keep(route, pages.w);
    }
    Ok(passed.client_open)
}

async fn ask<O: Outlet>(
    to: &mut Caller<'_, O>,
    request: &Request,
    plan: &Plan,
    route: &ProxyRoute,
    from: From<'_>,
    pages: Pages<'_>,
    ex: &mut Exchange,
) -> Result<(Acquired, GotHead), Fail> {
    let w = pages.w;
    let choice = Choice::of(plan, route, from, pages);
    let (retry_on, answers) = (&route.retry_on, plan.times.retry_answers);
    let mut tries = Tries::new(plan.times.retries, route.redispatch.filter(|_| !plan.persistence.force_persist));
    // What must not be repeated takes a kept connection only when it is certainly open, and
    // never for the first request of a client connection: later ones a client can send again
    // itself (HAProxy `http-reuse safe`).
    let mut kept = match (plan.idempotent, from.first) {
        (true, _) => Kept::Any,
        (false, false) => Kept::Checked,
        (false, true) => Kept::No,
    };
    let mut refusals = 0;
    loop {
        let conn = choice.connection_for(&mut to.watch, &mut tries, kept, ex).await?;
        let got = {
            let attempt = pin!(attempt(to.out, request, &conn, plan, w));
            to.watch.during(attempt).await.unwrap_or(Err(Miss::Final(LEFT)))
        };
        ex.moved(&conn.server);
        let miss = match got {
            Ok(got) => {
                let bytes = &got.buf.as_ref().expect("buffer").as_slice()[..got.len];
                let again = answers && tries.left() && (retry_on.statuses.contains(&status_of(bytes)) || (retry_on.junk_response && !parses(bytes, w)));
                if !again {
                    ex.stages.answered = Some(rt::now());
                    return Ok((conn, got));
                }
                tries.failed(conn.lease.server().number(), choice.is_pinned(&conn.lease));
                continue;
            }
            Err(m) => m,
        };
        let (retry, failure) = match miss {
            Miss::NotSent | Miss::Empty if conn.reused && kept == Kept::Any => {
                kept = Kept::No; // it was dead: one more try on a new connection
                continue;
            }
            Miss::Refused if refusals < REFUSALS => {
                refusals += 1;
                continue;
            }
            Miss::NotSent => (retry_on.conn_failure, Fail::Answer(502, "SH")),
            Miss::Refused => (retry_on.conn_failure, Fail::Answer(503, "SC")),
            Miss::Empty => (answers && retry_on.empty_response, Fail::Answer(502, "SH")),
            Miss::Timeout => (answers && retry_on.response_timeout, Fail::Answer(504, "sH")),
            Miss::Final(f) => (false, f),
        };
        let failed = Err(failure);
        conn.observe(&failed);
        if !(retry && tries.left()) {
            return failed;
        }
        tries.failed(conn.lease.server().number(), choice.is_pinned(&conn.lease));
    }
}

/// Whether a response head parses (`retry-on junk-response`).
fn parses(head: &[u8], w: &Worker) -> bool {
    let limits = head_limits(w);
    matches!(parse_response(head, &limits, Room::within(head, &limits).get()), Ok(Status::Complete { .. }))
}

/// Sends the request and waits for the response head.
async fn attempt<O: Outlet>(out: &mut O, request: &Request, conn: &Acquired, plan: &Plan, w: &Worker) -> Result<GotHead, Miss> {
    let bytes = request.bytes_for(conn.server.transport().addr, plan, w);
    // All that is waited for is the answer.
    let sent = match conn.server.post(bytes) {
        Ok(()) => Ok(()),
        Err(bytes) => send(&conn.server, bytes, plan.times.idle.into()).await.map(drop),
    };
    match sent {
        Ok(()) => {}
        Err(BodyError::SinkTimeout) => return Err(Miss::Timeout),
        // An HTTP/2 server can end a request that it has not read to its end, with an answer or
        // without: reading tells.
        Err(BodyError::Sink) if conn.server.cannot_ask() => return Err(Miss::Final(Fail::Answer(431, "PR"))),
        Err(BodyError::Sink) if conn.server.is_http2() => {}
        Err(_) => return Err(Miss::NotSent),
    }
    let mut buf = Some(w.sizes[plan.route].buf(out.takes_pipes() && conn.server.takes_pipes()));
    let mut interims = Interims::new(plan, w);
    loop {
        let len = read_head(&conn.server, &mut buf, w.svc.opts.max_response_head, plan.times.request).await.map_err(|e| match e {
            HeadError::Closed => Miss::Empty,
            HeadError::Timeout { .. } => Miss::Timeout,
            HeadError::Io(e) if is_refusal(&e) => Miss::Refused,
            HeadError::Io(e) if e.kind() == std::io::ErrorKind::ConnectionReset => Miss::Empty,
            HeadError::Truncated | HeadError::TooLarge | HeadError::Io(_) => Miss::Final(Fail::Answer(502, "SH")),
        })?;
        if !interims.pass(out, &mut buf, len).await.map_err(Miss::Final)? {
            return Ok(GotHead { buf, len });
        }
    }
}

/// The interim responses to one request.
pub(super) struct Interims<'a> {
    w: &'a Worker,
    /// The client knows of them.
    known: bool,
    /// It waits for a 100.
    waits: bool,
    left: u32,
}

impl<'a> Interims<'a> {
    /// A server that sends more of them does not come to an answer: each gives it more time.
    const MOST: u32 = 100;

    pub fn new(plan: &Plan, w: &'a Worker) -> Interims<'a> {
        Interims { w, known: plan.interim, waits: plan.expect_continue, left: Self::MOST }
    }

    /// Passes on the head in the first `len` bytes of `buf` if it is an interim one, and says
    /// whether it was. A 101 is final here. The client gets what we have read in it, not its bytes.
    pub async fn pass<O: Outlet>(&mut self, out: &mut O, buf: &mut Option<Buf>, len: usize) -> Result<bool, Fail> {
        const BAD: Fail = Fail::Answer(502, "PH");
        let b = buf.as_mut().expect("buffer");
        let head = &b.as_slice()[..len];
        let status = status_of(head);
        if !matches!(status, 100 | 102..=199) {
            return Ok(false);
        }
        self.left = self.left.checked_sub(1).ok_or(BAD)?;
        let limits = head_limits(self.w);
        let mut fields = Room::within(head, &limits);
        let Ok(Status::Complete { value: resp, .. }) = parse_response(head, &limits, fields.get()) else { return Err(BAD) };
        if self.known && (status != 100 || std::mem::take(&mut self.waits)) {
            out.interim(&resp).await.map_err(|_| Fail::Gone("CD"))?;
        }
        b.advance(len);
        Ok(true)
    }
}

fn head_limits(w: &Worker) -> uniproxy_h1::Limits {
    uniproxy_h1::Limits { max_head_bytes: w.svc.opts.max_response_head, ..w.svc.limits }
}
