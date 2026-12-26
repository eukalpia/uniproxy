//! Requests whose body is still on its way: it goes to the server while the answer comes back.
//!
//! A server may answer before it has read everything (a 401, a 413), as it reads (an echo, a
//! conversion, gRPC), or after. Waiting for the end of the upload first would let two full
//! socket buffers face each other: the server cannot write its answer, so it stops reading.
//!
//! Such a request gets one attempt: what has been passed on is not in our hands any more.

use std::cell::Cell;
use std::future::{Future, poll_fn};
use std::pin::{Pin, pin};
use std::task::Poll;
use std::time::{Duration, Instant};

use uniproxy_buf::Buf;
use uniproxy_core::pace::Way;
use uniproxy_rt::{self as rt, AsyncStream};

use super::acquire::{Choice, Kept, Tries};
use super::attempt::{LEFT, Interims};
use super::respond::{Answered, Asked, asks_on_connect, on_server_session, respond};
use super::recode::{Onward, Recoded};
use super::{Caller, Exchange, Fail, From, Intake, Outlet, Request};
use crate::decide::Plan;
use crate::io::{self, BodyError, BodyLimits, HeadError, Idle, send};
use crate::mirror::Copying;
use crate::reply::{Pages, status_of};
use crate::server_conn::{ServerConn, is_refusal};
use crate::service::ProxyRoute;

/// How long to look for the answer of a server that stopped taking the request body.
const EARLY_ANSWER_WAIT: Duration = Duration::from_millis(500);

/// What the two directions know of each other.
struct Between {
    /// When a byte of a body last moved, either way.
    moved: Cell<Instant>,
    /// All of the request has gone to the server.
    sent: Cell<bool>,
    /// The latest moment for the response head. Unknown while the body is on its way: a server
    /// owes no answer before the end of the request.
    head_by: Cell<Option<Instant>>,
    /// The response head is here.
    answered: Cell<bool>,
}

/// Runs the exchange. Returns whether the client connection stays usable.
#[allow(clippy::too_many_arguments)]
pub(super) async fn run<I: Intake, O: Outlet>(
    inn: &mut I,
    to: &mut Caller<'_, O>,
    (request, recoded): (&Request, Option<Box<Recoded>>),
    plan: &mut Plan,
    route: &ProxyRoute,
    from: From<'_>,
    pages: Pages<'_>,
    ex: &mut Exchange,
    arrived: &Cell<u64>,
) -> Result<bool, Fail> {
    let w = pages.w;
    let times = plan.times;
    let conn = {
        // A dead kept connection would lose the request; see `attempt` for the first one.
        let kept = if from.first || asks_on_connect(&pages, plan) { Kept::No } else { Kept::Checked };
        let mut tries = Tries::new(times.retries, route.redispatch.filter(|_| !plan.persistence.force_persist));
        Choice::of(plan, route, from, pages).connection_for(&mut to.watch, &mut tries, kept, ex).await?
    };
    on_server_session(&pages, plan, &conn, ex).await;
    let begun = send(&conn.server, request.bytes_for(&conn, plan, w), times.idle.into()).await.map(drop);
    if let Err(e) = &begun {
        let failed = match (e, conn.server.cannot_ask()) {
            (BodyError::SinkTimeout, _) => Some(Fail::Answer(504, "sH")),
            (_, Some(status)) => Some(Fail::Answer(status, "PR")),
            // An HTTP/2 server can end a request that it has not read to its end, with an answer or
            // without: reading tells.
            _ if conn.server.is_http2() => None,
            _ => Some(Fail::Answer(502, "SH")),
        };
        if let Some(fail) = failed {
            let failed = Err::<bool, _>(fail);
            conn.observe(&failed);
            return failed;
        }
    }

    let waits_for_100 = plan.expect_continue && request.sent == 0;
    let started = Instant::now();
    // `option independent-streams`: what goes to one side does not count as a word of it. The server has its
    // time from now on, whatever is still on its way to it.
    let (client_alone, server_alone) = (times.tunnel.client_alone, times.tunnel.server_alone);
    let head_by = server_alone.then(|| started + times.request);
    // A client that waits for the word of the server is not late as long as the server may take for an answer. (It may
    // go on without that word, and mostly does after a while: RFC 9110 10.1.1.)
    let moved = if waits_for_100 { started + times.request.saturating_sub(times.client) } else { started };
    let between = Between { moved: Cell::new(moved), sent: Cell::new(false), head_by: Cell::new(head_by), answered: Cell::new(false) };
    let limits = BodyLimits {
        framing: &w.svc.limits,
        max: plan.max_body,
        idle: Idle::between(times.client, times.idle).sharing(&between.moved, client_alone).at(&request.pace, Way::Up),
        trailers: conn.server.takes_trailers(),
    };

    let ended = {
        let mut upload = pin!(async {
            begun?;
            if request.copy.borrow().is_none() {
                return send_rest(inn, &conn.server, (request, recoded), &limits, arrived).await;
            }
            // Boxed: few requests are copied on their way.
            let to = Copying { to: &conn.server, copy: &request.copy };
            Box::pin(send_rest(inn, &to, (request, recoded), &limits, arrived)).await?;
            request.copy.take().into_iter().for_each(|copy| copy.send());
            Ok(())
        });
        let mut download = pin!(async {
            let mut buf = Some(w.sizes[plan.route].buf(to.out.takes_pipes() && conn.server.takes_pipes()));
            let mut to = Caller { out: &mut *to.out, watch: to.watch.once(&between.sent) };
            let head_len = {
                let answer = pin!(answer(&conn.server, to.out, &mut buf, w.svc.opts.max_response_head, &between, Interims::new(plan, w)));
                to.watch.during(answer).await.unwrap_or(Err(LEFT))?
            };
            ex.stages.answered = Some(rt::now());
            between.answered.set(true);
            if let Some(span) = &conn.trace {
                span.answered(status_of(&buf.as_ref().expect("buffer").as_slice()[..head_len]));
            }
            let asked = match between.sent.get() {
                true => Asked::Whole,
                false if waits_for_100 && arrived.get() == 0 => Asked::HeadOnly,
                false => Asked::Partly,
            };
            let idle = times.towards_client().sharing(&between.moved, server_alone);
            respond(&mut to, plan, route, Answered { conn: &conn, from: &from, buf, head_len, asked, idle, pace: &request.pace }, pages, ex).await
        });
        let mut sent: Option<Result<(), BodyError>> = None;
        let passed = poll_fn(|cx| {
            // The upload first: a server that answers at its end finds it ended.
            if sent.is_none()
                && let Poll::Ready(r) = upload.as_mut().poll(cx)
            {
                let now = Instant::now();
                match &r {
                    Ok(()) => {
                        between.sent.set(true);
                        between.head_by.set(head_by.or(Some(now + times.request)));
                    }
                    // A server that stops reading may have answered already (413, 401): that
                    // answer is better than ours.
                    Err(BodyError::Sink | BodyError::SinkTimeout) => between.head_by.set(Some(now + EARLY_ANSWER_WAIT)),
                    Err(e) => return Poll::Ready(Err(clients_fault(e, between.answered.get()))),
                }
                sent = Some(r);
            }
            download.as_mut().poll(cx)
        })
        .await;
        let passed = match (passed, &sent) {
            (Err(Fail::Answer(..)), Some(Err(BodyError::SinkTimeout))) if !between.answered.get() => Err(Fail::Answer(504, "sD")),
            (Err(Fail::Answer(..)), Some(Err(BodyError::Sink))) if !between.answered.get() => Err(Fail::Answer(502, "SD")),
            (passed, _) => passed,
        };
        // A complete answer does not end an upload that the server goes on reading (HAProxy
        // lets it pass, too): it may be doing something with it.
        if sent.is_none() && passed.as_ref().is_ok_and(|p| !p.cut_request) {
            sent = Some(upload.await);
        }
        passed.map(|p| (p, sent))
    };
    ex.moved(&conn.server);
    conn.observe(&ended);
    let (passed, sent) = ended?;
    ex.request_read = matches!(sent, Some(Ok(())));
    if ex.request_read && passed.server_clean {
        conn.keep(route, w);
    }
    Ok(ex.request_read && passed.client_open)
}

/// Sends the rest of the body of `request`.
async fn send_rest<I: Intake, T: AsyncStream>(inn: &mut I, to: &T, (request, recoded): (&Request, Option<Box<Recoded>>), limits: &BodyLimits<'_>, arrived: &Cell<u64>) -> Result<(), BodyError> {
    let Some(mut recoded) = recoded else {
        return inn.send_body(to, request.body, request.sent, limits, arrived).await;
    };
    let rest = async |to: &Onward<'_, T>| match request.arrived {
        true => Ok(()),
        false => inn.send_body(to, request.body, request.sent, limits, arrived).await,
    };
    Box::pin(recoded.send(to, limits.idle, rest)).await
}

/// The response to a request body that the client did not deliver.
pub(super) fn clients_fault(e: &BodyError, answered: bool) -> Fail {
    let (status, term) = match e {
        BodyError::Framing(_) | BodyError::Coding => (400, "CR"),
        BodyError::TooLarge => (413, "PR"),
        BodyError::Timeout => (408, "cD"),
        BodyError::Source | BodyError::Sink | BodyError::SinkTimeout => return Fail::Gone("CD"),
    };
    // Once a response is on its way there is no room for another one.
    if answered { Fail::Gone(term) } else { Fail::Answer(status, term) }
}

/// Waits for the final response head, passing interim ones on. Returns its length in `buf`.
async fn answer<O: Outlet>(
    server: &ServerConn,
    out: &mut O,
    buf: &mut Option<Buf>,
    max_head: usize,
    between: &Between,
    mut interims: Interims<'_>,
) -> Result<usize, Fail> {
    loop {
        let got = {
            let mut head = pin!(io::head(server, buf, max_head));
            let mut timer = None;
            poll_fn(|cx| {
                if let Poll::Ready(r) = head.as_mut().poll(cx) {
                    return Poll::Ready(Some(r));
                }
                match between.head_by.get() {
                    Some(at) => Pin::new(timer.get_or_insert_with(|| rt::sleep_until(at))).poll(cx).map(|()| None),
                    None => Poll::Pending, // the end of the upload polls this again
                }
            })
            .await
        };
        let len = match got {
            Some(Ok(n)) => n,
            None | Some(Err(HeadError::Timeout { .. })) => return Err(Fail::Answer(504, "sH")),
            Some(Err(HeadError::Io(e))) if is_refusal(&e) => return Err(Fail::Refused),
            Some(Err(_)) => return Err(Fail::Answer(502, "SH")),
        };
        let waited = interims.waits();
        if !interims.pass(out, buf, len).await? {
            return Ok(len);
        }
        if waited && !interims.waits() {
            // Now it is the turn of the client.
            between.moved.set(Instant::now());
        }
    }
}
