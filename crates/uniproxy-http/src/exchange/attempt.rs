//! Requests that are in our hands whole: asking servers until one answers (HAProxy `retries`,
//! `retry-on`).

use std::pin::pin;
use std::time::Duration;

use uniproxy_buf::Buf;
use uniproxy_h1::{Status, parse_response};
use uniproxy_rt::{self as rt, AsyncStream as _};

use super::acquire::{Acquired, Choice, Kept, Tries};
use super::respond::{Answered, Asked, asks_on_connect, on_server_session, respond};
use super::{Caller, Exchange, Fail, From, Outlet, Request};
use crate::decide::Plan;
use crate::fields::Room;
use crate::io::{HeadError, SendError, read_head, send_checked};
use crate::reply::{Pages, status_of};
use crate::server_conn::{ServerConn, is_refusal};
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
pub(super) struct GotHead {
    pub buf: Option<Buf>,
    pub len: usize,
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
    // (`pin!`: an `.await` alone copies the state of what it waits for, which is large.)
    let (conn, GotHead { buf, len }) = pin!(ask(to, request, plan, route, from, pages, ex)).await?;
    let answered = Answered { conn: &conn, from: &from, buf, head_len: len, asked: Asked::Whole, idle: plan.times.towards_client(), pace: &request.pace };
    let passed = pin!(respond(to, plan, route, answered, pages, ex)).await;
    ex.moved(&conn.server);
    conn.observe(&passed);
    let passed = passed?;
    if passed.server_clean {
        conn.keep(route, pages.w);
    }
    Ok(passed.client_open)
}

/// Asks servers until one answers: the connection, with the head of the answer.
pub(super) async fn ask<O: Outlet>(
    to: &mut Caller<'_, O>,
    request: &Request,
    plan: &Plan,
    route: &ProxyRoute,
    from: From<'_>,
    pages: Pages<'_>,
    ex: &mut Exchange,
) -> Result<(Acquired, GotHead), Fail> {
    let w = pages.w;
    let mut choice = Choice::of(plan, route, from, pages);
    choice.says = request.for_first_message(plan, route, w);
    let (retry_on, answers) = (&route.retry_on, plan.times.retry_answers);
    let mut tries = Tries::new(plan.times.retries, route.redispatch.filter(|_| !plan.persistence.force_persist));
    // What must not be repeated takes a kept connection only when it is certainly open, and
    // never for the first request of a client connection: later ones a client can send again
    // itself (HAProxy `http-reuse safe`).
    let mut kept = match (plan.idempotent, from.first) {
        (true, _) => Kept::Any,
        (false, false) if !asks_on_connect(&pages, plan) => Kept::Checked,
        (false, _) => Kept::No,
    };
    let mut refusals = 0;
    let mut repeated = false;
    let mut early = plan.early.as_ref();
    loop {
        let conn = choice.connection_for(&mut to.watch, &mut tries, kept, ex).await?;
        on_server_session(&pages, plan, &conn, ex).await;
        early = early.filter(|early| early.is_pending());
        let was_told = choice.says.is_some() && conn.server.has_got(request.head.len());
        let got = {
            let attempt = pin!(attempt(to.out, (request, was_told), &conn, plan, w));
            to.watch.during(attempt).await.unwrap_or(Err(Miss::Final(LEFT)))
        };
        ex.moved(&conn.server);
        let miss = match got {
            Ok(got) => {
                let bytes = &got.buf.as_ref().expect("buffer").as_slice()[..got.len];
                let status = status_of(bytes);
                if let Some(span) = &conn.trace {
                    span.answered(status);
                }
                // The server does not want what may be a repetition: it gets the request when we know that it is none.
                if status == crate::early::TOO_EARLY && (was_told || early.is_some()) {
                    choice.says = None;
                    let is_over = match early.take() {
                        Some(early) => to.watch.during(pin!(early.finish())).await.ok_or(LEFT)?,
                        None => true,
                    };
                    if is_over {
                        continue;
                    }
                }
                let mut junk = false;
                let again = answers
                    && tries.left()
                    && (retry_on.statuses.contains(&status)
                        || (retry_on.junk_response && {
                            junk = !parses(bytes, w);
                            junk
                        }));
                if !again {
                    ex.stages.answered = Some(rt::now());
                    return Ok((conn, got));
                }
                if junk && let Some(span) = &conn.trace {
                    span.failed("junk_response");
                }
                conn.lease.server().passive().report_response((!junk).then_some(status));
                choice.missed(&mut tries, &conn.lease);
                continue;
            }
            Err(m) => m,
        };
        let (retry, failure) = match miss {
            Miss::NotSent | Miss::Empty if conn.reused && kept == Kept::Any => {
                if let Some(span) = &conn.trace {
                    span.failed("connection_closed");
                }
                kept = Kept::No; // it was dead: one more try on a new connection
                continue;
            }
            Miss::Refused if refusals < REFUSALS => {
                if let Some(span) = &conn.trace {
                    span.failed("refused");
                }
                refusals += 1;
                continue;
            }
            Miss::NotSent => (retry_on.conn_failure, Fail::Answer(502, "SH")),
            Miss::Refused => (retry_on.conn_failure, Fail::Answer(503, "SC")),
            Miss::Empty => {
                // Of ourselves only once: a request that ends its server must not go round all of them.
                let once = retry_on.safe_empty_response && plan.safe && !std::mem::replace(&mut repeated, true);
                (answers && (retry_on.empty_response || once), Fail::Answer(502, "SH"))
            }
            Miss::Timeout => (answers && retry_on.response_timeout, Fail::Answer(504, "sH")),
            Miss::Final(f) => (false, f),
        };
        let failed = Err(failure);
        conn.observe(&failed);
        if !(retry && tries.left()) {
            return failed;
        }
        if choice.missed(&mut tries, &conn.lease) {
            // The same one again, which may be starting at the moment. Nobody waits for its place meanwhile.
            drop(conn);
            let pause = pin!(rt::sleep(plan.times.connect.min(Duration::from_secs(1))));
            to.watch.during(pause).await.ok_or(LEFT)?;
        }
    }
}

/// Whether a response head parses (`retry-on junk-response`).
fn parses(head: &[u8], w: &Worker) -> bool {
    let limits = head_limits(w);
    matches!(parse_response(head, &limits, Room::within(head, &limits).get()), Ok(Status::Complete { .. }))
}

/// Sends the request, if the server has not got it already, and waits for the response head.
async fn attempt<O: Outlet>(out: &mut O, (request, was_told): (&Request, bool), conn: &Acquired, plan: &Plan, w: &Worker) -> Result<GotHead, Miss> {
    // All that is waited for is the answer.
    let post = || {
        let bytes = request.bytes_for(conn, plan, w);
        if request.rest.is_none() { conn.server.post(bytes) } else { Err(bytes) }
    };
    let sent = match if was_told { Ok(()) } else { post() } {
        Ok(()) => Ok(()),
        Err(bytes) => match (send_checked(&conn.server, bytes, plan.times.idle.into()).await, &request.rest) {
            // Boxed: few requests have so much behind them.
            (Ok(_), Some(rest)) => Box::pin(send_behind(&conn.server, rest, plan.times.idle)).await,
            (sent, _) => sent.map(drop),
        },
    };
    match sent {
        Ok(()) => {}
        Err(SendError::Timeout) => return Err(Miss::Timeout),
        Err(_) if let Some(status) = conn.server.cannot_ask() => return Err(Miss::Final(Fail::Answer(status, "PR"))),
        // An HTTP/2 server can end a request that it has not read to its end, with an answer or
        // without: reading tells.
        Err(SendError::NothingSent | SendError::Partial) if conn.server.is_http2() => {}
        // Only a plain TCP write that failed before the first byte guarantees nothing reached the server.
        Err(SendError::NothingSent) if conn.server.as_tcp().is_some() => return Err(Miss::NotSent),
        Err(SendError::NothingSent | SendError::Partial) => return Err(Miss::Empty),
    }
    let mut buf = Some(w.sizes[plan.route].buf(out.takes_pipes() && conn.server.takes_pipes()));
    // One deadline for the final response head: interim responses do not extend it.
    let deadline = rt::now() + plan.times.request;
    let mut left = plan.times.request;
    let mut interims = Interims::new(plan, w);
    loop {
        let len = read_head(&conn.server, &mut buf, w.svc.opts.max_response_head, left).await.map_err(|e| match e {
            HeadError::Closed => Miss::Empty,
            HeadError::Timeout { .. } => Miss::Timeout,
            HeadError::Io(e) if is_refusal(&e) => Miss::Refused,
            HeadError::Io(e) if e.kind() == std::io::ErrorKind::ConnectionReset => Miss::Empty,
            HeadError::Truncated | HeadError::TooLarge | HeadError::Io(_) => Miss::Final(Fail::Answer(502, "SH")),
        })?;
        if !interims.pass(out, &mut buf, len).await.map_err(Miss::Final)? {
            return Ok(GotHead { buf, len });
        }
        left = deadline.saturating_duration_since(rt::now());
        let has_head = buf.as_ref().is_some_and(|b| crate::io::find_head_end(b.as_slice(), &mut 0).is_some());
        if left.is_zero() && !has_head {
            return Err(Miss::Timeout);
        }
    }
}

/// Sends a body behind its head, piece by piece, so that the others on this thread have their turn meanwhile.
async fn send_behind(server: &ServerConn, body: &[u8], idle: Duration) -> Result<(), SendError> {
    const PIECE: usize = 64 * 1024;
    for piece in body.chunks(PIECE) {
        // (The head has gone already.)
        let sent = send_checked(server, Buf::from_vec(piece.to_vec()), idle.into()).await;
        sent.map_err(|e| if e == SendError::Timeout { e } else { SendError::Partial })?;
        rt::yield_now().await;
    }
    Ok(())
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
    /// A server that sends more of them does not come to an answer.
    const MOST: u32 = 16;

    pub fn new(plan: &Plan, w: &'a Worker) -> Interims<'a> {
        Interims { w, known: plan.interim, waits: plan.expect_continue, left: Self::MOST }
    }

    /// Whether the client still waits for a 100.
    pub fn waits(&self) -> bool {
        self.waits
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
