//! One request of an HTTP/1 connection, from its head to the line in the log.
//!
//! Most of what a request needs is at hand at once: what it asks for is decided without waiting, and
//! a file in memory mostly goes out in one call. All that happens on the stack ([`Turn::take`]).
//! Only a request that has to wait has a state in memory, which lives no longer than it does
//! ([`Turn::go_on`]): a connection that rests carries none of it.

use std::cell::Cell;
use std::pin::pin;
use std::rc::Rc;
use std::time::Duration;

use uniproxy_buf::Buf;
use uniproxy_h1::{BodyKind, H1Error, Status, expects_continue, parse_request, request_body};
use uniproxy_route::RouteId;
use uniproxy_rt::{self as rt, AsyncStream, Leaving};

use super::ends::{Counting, Http1In, Http1Out, room, spare};
use crate::access_log::{self, LogLine, Reached};
use crate::bad_message;
use crate::client_conn::ClientConn;
use crate::decide::{self, Broken, Follows, Memo, Plan, Waiting};
use crate::exchange::{self, Exchange, Outlet};
use crate::fields::Room;
use crate::files::{Quick, Reader, send_file, send_now, send_parts};
use crate::io::{self, BodyError, send_bytes};
use crate::reply::{Halt, Over, OwnReply};
use crate::service::Worker;
use crate::timeline::Arrival;

/// The connection.
pub(super) struct Line<'a, C> {
    pub client: C,
    pub conn: Rc<ClientConn>,
    pub w: &'a Rc<Worker>,
    pub leaving: Leaving,
    /// What has been read and not used yet: the request comes first in it.
    pub buf: Option<Buf>,
    /// The number of the server it used last (`prefer_last_server`).
    pub last_server: Option<u64>,
}

/// What comes after a request.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum After {
    /// The next one.
    Next,
    /// The end of the connection. `unread`: the client has sent something that nobody will read.
    End { unread: bool },
    /// The client has gone, or a rule has broken off its connection.
    Gone,
}

/// A request that has been decided, or has to wait before it can be.
pub(super) struct Turn {
    came: Arrival,
    memo: Memo,
    line: Option<LogLine>,
    ex: Exchange,
    head_len: usize,
    /// The client sent HEAD.
    head_only: bool,
    halted: Result<Plan, Halt>,
    /// What is left of a file that has begun to be sent.
    begun: Option<Begun>,
}

struct Begun {
    head: Vec<u8>,
    /// So much of the head has gone.
    from: usize,
    body: Reader,
    close: bool,
}

/// What came of a request at once.
#[allow(clippy::large_enum_variant, reason = "it is a moment on the stack, and then in the box of the wait")]
pub(super) enum Taken {
    Over(After),
    /// It has to wait.
    Waits(Turn),
}

impl Turn {
    /// Decides the request whose head is the first `head_len` bytes, and answers it if that takes no
    /// waiting.
    pub fn take<C: AsyncStream>(l: &mut Line<'_, C>, head_len: usize, came: Arrival) -> Taken {
        let head = &l.buf.as_ref().expect("buffer").as_slice()[..head_len];
        let mut memo = Memo::new(came);
        memo.quick = true;
        let halted = decide_head(l.w, &l.conn, head, &mut memo);
        let line = l.w.log.as_ref().map(|_| LogLine::of_head(head));
        let head_only = head.starts_with(b"HEAD ");
        let mut turn = Turn { came, memo, line, ex: Exchange::new(head_len), head_len, head_only, halted, begun: None };
        let Err(Halt::Over(Over::File(file))) = &turn.halted else { return Taken::Waits(turn) };

        let route = file.route;
        let close = file.close || l.conn.session.stops(l.w.svc.opts.close_spread);
        let (head, body) = (head_of(file, &turn.memo, &l.conn, close, l.w), file.body());
        turn.ex.status = file.entry.whole.status;
        turn.ex.stages.answered = Some(rt::now());
        let mut left = &head[..];
        let all = send_now(&Counting { io: &l.client, sent: &turn.ex.bytes_out }, &mut left, &body).map_err(drop);
        if all == Ok(false) {
            let from = head.len() - left.len();
            turn.begun = Some(Begun { head, from, body, close });
            return Taken::Waits(turn);
        }
        spare(head);
        l.buf.as_mut().expect("buffer").advance(head_len);
        turn.ex.term = if all.is_ok() { "LR" } else { "CD" };
        turn.finish(&l.conn, Some(route), l.w);
        let keep = all.is_ok() && !close;
        Taken::Over(if keep { After::Next } else { turn.end(&l.buf) })
    }

    /// The rest of a request that has to wait.
    pub async fn go_on<C: AsyncStream>(mut self, l: &mut Line<'_, C>) -> After {
        let Line { client, conn, w, leaving, buf, last_server } = l;
        let opts = &w.svc.opts;
        let halted = std::mem::replace(&mut self.halted, Err(Halt::Over(Over::Part(rt::Parting::Close))));
        let decided = match halted {
            Ok(plan) => Ok(plan),
            Err(Halt::Over(over)) => Err(over),
            // Boxed: few requests wait for this.
            Err(halt) => {
                let mut asked = Asked { w, conn, client, leaving: &mut *leaving, buf: &mut *buf, head_len: self.head_len };
                match Box::pin(decide::settle(&mut asked, halt, &mut self.memo, w)).await {
                    Some(decided) => decided,
                    None => return After::Gone,
                }
            }
        };
        buf.as_mut().expect("buffer").advance(self.head_len);

        let who = self.memo.client(conn).clone();
        let ex = &mut self.ex;
        let mut out = Http1Out::to(client, opts.write_timeout);
        let (route, keep) = match decided {
            Ok(plan) => {
                let (route, mut inn) = (plan.route, Http1In { io: client, buf: &mut *buf });
                let from = exchange::From { peer: who.peer, client: who.as_client(), session: &conn.session, first: self.came.first, last_server: *last_server };
                let kept = conn.session.unless_killed(pin!(exchange::run(&mut inn, &mut out, plan, from, leaving, w, ex))).await;
                let keep = kept.unwrap_or_else(|| {
                    ex.term = ex.abandoned();
                    false
                });
                *last_server = ex.served_by.or(*last_server);
                (Some(route), keep)
            }
            Err(Over::File(file)) => {
                // (After a wait nothing of it has been sent.)
                let begun = self.begun.take().unwrap_or_else(|| {
                    let close = file.close || conn.session.stops(opts.close_spread);
                    Begun { head: head_of(&file, &self.memo, conn, close, w), from: 0, body: file.body(), close }
                });
                ex.status = file.entry.whole.status;
                ex.stages.answered = Some(rt::now());
                let sent = conn.session.unless_killed(pin!(begun.rest(client, &file, &ex.bytes_out))).await;
                // HAProxy: "the session was locally processed and was not passed to a server".
                ex.term = match sent {
                    Some(Ok(())) => "LR",
                    Some(Err(BodyError::SinkTimeout)) => "cD",
                    _ => "CD",
                };
                let keep = matches!(sent, Some(Ok(()))) && !begun.close;
                spare(begun.head);
                (Some(file.route), keep)
            }
            Err(Over::Part(how)) => {
                conn.session.part(how);
                ex.parted();
                self.finish(&who, None, w);
                return After::Gone;
            }
            Err(Over::Reply(OwnReply { mut bytes, denied, mut close, delay, cached, pace })) => {
                if let Some(d) = delay {
                    // (A client that leaves gives up its place.)
                    stays(leaving, d).await;
                }
                if !close && conn.session.stops(opts.close_spread) {
                    crate::head::insert_header(&mut bytes, b"connection", b"close");
                    close = true;
                }
                ex.answered(&bytes);
                (ex.cached, ex.denied) = (cached, denied);
                // The body nobody asked for must not be taken for the next request.
                let keep = out.answer(bytes, self.head_only, &pace).await.is_ok() && !close && skip_body(client, buf, self.memo.follows, w).await;
                (None, keep)
            }
        };
        self.finish(&who, route, w);
        if keep { After::Next } else { self.end(buf) }
    }

    fn finish(&mut self, who: &ClientConn, route: Option<usize>, w: &Worker) {
        let reached = Reached { site: self.memo.site, route };
        access_log::finished(w, who, reached, self.line.as_ref(), &mut self.ex, self.memo.txn(), &self.came);
    }

    fn end(&self, buf: &Option<Buf>) -> After {
        After::End { unread: (self.memo.follows.is_some() && !self.ex.request_read) || buf.as_ref().is_some_and(|b| !b.is_empty()) }
    }
}

fn head_of(file: &Quick, memo: &Memo, conn: &Rc<ClientConn>, close: bool, w: &Worker) -> Vec<u8> {
    let (mut head, router) = (room(), &w.svc.router);
    let site = memo.site.expect("a file has a site");
    let rules = [&router.site_config(site).response_headers, &router.route_config(RouteId::from_index(file.route)).response_headers];
    file.head(rules, w.svc.alternative(memo.client(conn), site.index()), close, &mut head);
    head
}

impl Begun {
    async fn rest<C: AsyncStream>(&self, client: &C, file: &Quick, sent: &Cell<u64>) -> Result<(), BodyError> {
        let (to, mut left) = (&Counting { io: client, sent }, &self.head[self.from..]);
        if !send_file(to, &mut left, &self.body, file.idle).await? {
            send_parts(to, [left, self.body.in_memory().unwrap_or_default()], file.idle).await?;
        }
        Ok(())
    }
}

/// A request whose head, the first `head_len` bytes of `buf`, is being decided.
pub(super) struct Asked<'a, C> {
    w: &'a Worker,
    conn: &'a Rc<ClientConn>,
    client: &'a C,
    leaving: &'a mut Leaving,
    buf: &'a mut Option<Buf>,
    head_len: usize,
}

impl<C> Asked<'_, C> {
    fn head(&self) -> &[u8] {
        &self.buf.as_ref().expect("buffer").as_slice()[..self.head_len]
    }
}

impl<C: AsyncStream> Waiting for Asked<'_, C> {
    fn decide(&self, memo: &mut Memo) -> Result<Plan, Halt> {
        decide_head(self.w, self.conn, self.head(), memo)
    }

    async fn pause(&mut self, time: Duration) -> Result<(), Broken> {
        if stays(self.leaving, time).await { Ok(()) } else { Err(Broken::Gone) }
    }

    async fn body(&mut self, enough: usize, time: Duration) -> Result<Vec<u8>, Broken> {
        let limits = &self.w.svc.limits;
        let mut fields = Room::within(self.head(), limits);
        let Ok(Status::Complete { value: req, .. }) = parse_request(self.head(), limits, fields.get()) else { return Err(Broken::Refused(400)) };
        let body = request_body(&req).map_err(|e| Broken::Refused(e.status_code()))?;
        // A client that waits for a 100 would wait for us, and we for it.
        if expects_continue(req.headers) && self.buf.as_ref().is_some_and(|b| b.len() == self.head_len) {
            let go_on = b"HTTP/1.1 100 Continue\r\n\r\n".to_vec();
            send_bytes(self.client, go_on, self.w.svc.opts.head_timeout).await.map_err(|_| Broken::Gone)?;
        }
        io::peek_body(self.client, self.buf, self.head_len, body, enough, limits, time).await.map_err(|e| match e {
            BodyError::Framing(_) | BodyError::TooLarge => Broken::Refused(400),
            BodyError::Timeout => Broken::Refused(408),
            BodyError::Source | BodyError::Sink | BodyError::SinkTimeout => Broken::Gone,
        })
    }
}

/// Waits for `time`. False when the client has left before it is over.
async fn stays(leaving: &mut Leaving, time: Duration) -> bool {
    rt::timeout(time, leaving).await.is_err()
}

/// Throws away the body of a request that was answered without it. False when that cannot be
/// done cheaply: then the connection must end.
async fn skip_body<C: AsyncStream>(client: &C, buf: &mut Option<Buf>, follows: Option<Follows>, w: &Worker) -> bool {
    const MOST: u64 = 64 * 1024;
    let Some(Follows { framing, waits }) = follows else { return true };
    if waits && buf.as_ref().is_some_and(Buf::is_empty) {
        return false; // it may come, or not
    }
    io::skip_body(client, buf, framing, MOST, &w.svc.limits, w.svc.opts.head_timeout).await
}

/// Parses one request head and decides it. Synchronous: everything borrowed from the buffer
/// is owned by the result before anything waits.
fn decide_head(w: &Worker, conn: &Rc<ClientConn>, head: &[u8], memo: &mut Memo) -> Result<Plan, Halt> {
    let mut fields = Room::within(head, &w.svc.limits);
    let req = match parse_request(head, &w.svc.limits, fields.get()) {
        Ok(Status::Complete { value, .. }) => value,
        Ok(Status::Partial) => return Err(decide::error(w, 400)),
        Err(e) => return Err(refused(w, conn, head, e)),
    };
    let body = request_body(&req).map_err(|e| refused(w, conn, head, e))?;
    memo.follows = (body != BodyKind::None).then(|| Follows { framing: body, waits: expects_continue(req.headers) });
    decide::decide(w, conn, &req, body, memo)
}

fn refused(w: &Worker, conn: &ClientConn, head: &[u8], error: H1Error) -> Halt {
    bad_message::request(w, conn, head, error);
    decide::error(w, error.status_code())
}
