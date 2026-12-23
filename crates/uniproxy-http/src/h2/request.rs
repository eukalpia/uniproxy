//! One HTTP/2 request: its fields as the request the rest of the proxy works with, and the
//! client's two sides of its exchange.

use std::cell::Cell;
use std::pin::pin;
use std::rc::Rc;
use std::time::Duration;

use uniproxy_buf::Buf;
use uniproxy_core::pace::{Pace, Way};
use uniproxy_core::pipe::{End, Patience, pipe_at};
use uniproxy_h1::{BodyKind, Header, Limits, Request, Status, Version, is_forbidden_trailer, parse_response};
use uniproxy_h2conn::ErrorCode;
use uniproxy_rt::{self as rt, AsyncStream, Leaving};

use super::extended::{Extended, Tunnel};
use super::link::{Inbox, Link};
use super::serve::{Served, Serving};
use crate::access_log::{self, LogLine, Reached};
use crate::client_conn::ClientConn;
use crate::decide::{self, Broken, Memo, Plan, Waiting};
use crate::exchange::{self, Body, Coding, Exchange, Gone, Head, Inlined, Intake, Outlet};
use crate::fields::Room;
use crate::head::method_from;
use crate::io::{BodyError, BodyLimits, Idle, Tap, is_full, last_chunk, send, widen};
use crate::reply::{Halt, OwnReply};
use crate::server_conn::ServerConn;
use crate::service::Worker;
use crate::timeline::Arrival;
use crate::txn::Txn;

/// The fields of a request, in HTTP/1 terms.
struct Fields {
    method: Vec<u8>,
    target: Vec<u8>,
    /// `host` first (from `:authority`), cookies joined (RFC 9113 8.2.3).
    headers: Vec<(Vec<u8>, Vec<u8>)>,
    /// The stream is asked for another protocol.
    extended: Option<Extended>,
}

impl Fields {
    /// `None` without a method. (The connection has validated the fields already.)
    fn of(headers: Vec<(Vec<u8>, Vec<u8>)>) -> Option<Fields> {
        let (mut method, mut path, mut authority, mut extended) = (None, None, None, None);
        let mut fields = Vec::with_capacity(headers.len() + 1);
        let mut cookies: Vec<Vec<u8>> = Vec::new();
        for (n, v) in headers {
            match n.as_slice() {
                b":method" => method = Some(v),
                b":path" => path = Some(v),
                b":authority" => authority = Some(v),
                b":scheme" => {}
                b":protocol" => extended = Some(Extended::new(v)),
                b"cookie" => cookies.push(v),
                b"host" => {
                    authority.get_or_insert(v);
                }
                _ => fields.push((n, v)),
            }
        }
        if let Some(a) = authority {
            fields.insert(0, (b"host".to_vec(), a));
        }
        if !cookies.is_empty() {
            fields.push((b"cookie".to_vec(), cookies.join(&b"; "[..])));
        }
        if let Some(e) = &extended {
            method = Some(b"GET".to_vec());
            e.ask(&mut fields);
        }
        Some(Fields { method: method?, target: path.unwrap_or_else(|| b"*".to_vec()), headers: fields, extended })
    }

    fn decide(&self, w: &Worker, conn: &Rc<ClientConn>, ended: bool, memo: &mut Memo) -> Result<Plan, Halt> {
        let headers: Vec<Header<'_>> = self.headers.iter().map(|(n, v)| Header { name: n, value: v }).collect();
        let req = Request { method: method_from(&self.method), target: &self.target, version: Version::Http11, headers: &headers };
        // The connection checks the DATA frames against `content-length`.
        let length = headers
            .iter()
            .find(|h| h.name == b"content-length")
            .and_then(|h| std::str::from_utf8(h.value).ok()?.parse::<u64>().ok());
        // What follows a request for another protocol is no body.
        let body = match (ended || self.extended.is_some(), length) {
            (true, _) => BodyKind::None,
            (false, Some(n)) => BodyKind::Length(n),
            (false, None) => BodyKind::Chunked,
        };
        decide::decide(w, conn, &req, body, memo)
    }

    /// The length of the same head in HTTP/1, which tells more than the compressed one.
    fn size(&self) -> usize {
        let line = self.method.len() + self.target.len() + b"  HTTP/1.1\r\n\r\n".len();
        line + self.headers.iter().map(|(n, v)| n.len() + v.len() + b": \r\n".len()).sum::<usize>()
    }

    fn log_line(&self) -> LogLine {
        let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
        LogLine { method: text(&self.method), target: text(&self.target), version: "HTTP/2.0".into() }
    }
}

/// Starts serving a request in a task of its own; a reset of the stream ends the task.
pub(super) fn start(link: &Rc<Link<Serving>>, id: u32, headers: Vec<(Vec<u8>, Vec<u8>)>, ended: bool) {
    let Some(fields) = Fields::of(headers) else {
        let _ = link.conn.borrow_mut().send_reset(id, ErrorCode::PROTOCOL_ERROR);
        return;
    };
    let served = Rc::new(Served::default());
    if ended {
        served.inbox.end();
    }
    link.register(id, served.clone());
    // The head comes at once: how long it took is not known.
    let now = rt::now();
    let came = Arrival::new(&link.side.w, &link.side.conn, id, link.side.last_request.replace(Some(now)), now, Some(now));
    let (link, stream) = (link.clone(), served.clone());
    served.task.set(Some(rt::spawn(async move {
        serve(&link, id, came, fields, ended, &stream.inbox).await;
        link.unregister(id);
        link.flush_soon();
    })));
}

const _: () = assert!(uniproxy_rules::MOST_BODY <= 65_536 / 2 && decide::BODY_SEEN <= uniproxy_rules::MOST_BODY);

/// A request that is being decided.
struct Asked<'a> {
    w: &'a Worker,
    conn: &'a Rc<ClientConn>,
    fields: &'a Fields,
    ended: bool,
    inbox: &'a Inbox,
}

impl Waiting for Asked<'_> {
    fn decide(&self, memo: &mut Memo) -> Result<Plan, Halt> {
        self.fields.decide(self.w, self.conn, self.ended, memo)
    }

    /// (A reset of the stream ends the whole task, and the wait with it.)
    async fn pause(&mut self, time: Duration) -> Result<(), Broken> {
        rt::sleep(time).await;
        Ok(())
    }

    /// `enough` is at most half of the stream's window: a client can always send as much, also
    /// one that pads its frames (what padding took comes back when it is half of the window).
    async fn body(&mut self, enough: usize, time: Duration) -> Result<Vec<u8>, Broken> {
        let arrived = async {
            while !self.inbox.has_ended() && self.inbox.waiting() < enough {
                self.inbox.arrived.wait().await;
            }
        };
        rt::timeout(time, arrived).await.map_err(|_| Broken::Refused(408))?;
        Ok(self.inbox.peek())
    }
}

async fn serve(link: &Link<Serving>, id: u32, came: Arrival, fields: Fields, ended: bool, inbox: &Inbox) {
    let Serving { w, conn, last_server, .. } = &link.side;
    let (stream, extended) = (Stream { link, id, inbox }, fields.extended.as_ref());
    conn.session.count_request();
    let mut memo = Memo::new(came);
    let mut asked = Asked { w, conn, fields: &fields, ended, inbox };
    let decided = match asked.decide(&mut memo) {
        Ok(plan) => Ok(plan),
        // Boxed: few requests wait, and every connection would carry the state of it.
        Err(halt) => match Box::pin(decide::settle(&mut asked, halt, &mut memo, w)).await {
            Some(decided) => decided,
            None => return,
        },
    };
    let who = memo.client(conn);
    let mut done = Finished {
        w,
        who,
        reached: Reached { site: memo.site, route: decided.as_ref().ok().map(|p| p.route) },
        line: w.log.as_ref().map(|_| fields.log_line()),
        ex: Exchange::new(fields.size()),
        txn: memo.txn(),
        came,
        reset: true,
    };
    let mut out = Http2Out { stream, extended, done: false, cut: ErrorCode::INTERNAL_ERROR, write_timeout: w.svc.opts.write_timeout };
    match decided {
        Ok(plan) => {
            let from = exchange::From { peer: who.peer, client: who.as_client(), session: &conn.session, first: id == 1, last_server: last_server.get() };
            // A client that leaves, or resets the stream, ends this whole task.
            let (inn, mut never) = (&mut Http2In { stream, extended: extended.is_some() }, Leaving::NEVER);
            exchange::run(inn, &mut out, plan, from, &mut never, w, &mut done.ex).await;
            last_server.set(done.ex.served_by.or(last_server.get()));
        }
        Err(OwnReply { bytes, delay, cached, pace, .. }) => {
            if let Some(d) = delay {
                rt::sleep(d).await;
            }
            done.ex.answered(&bytes);
            done.ex.cached = cached;
            let _ = out.answer(bytes, fields.method == b"HEAD", &pace).await;
        }
    }
    out.close();
    done.reset = false;
}

/// Logs and counts a request when it is over, also when the client resets its stream: that
/// drops the task wherever it waits.
struct Finished<'a> {
    w: &'a Worker,
    who: &'a ClientConn,
    reached: Reached,
    line: Option<LogLine>,
    ex: Exchange,
    txn: Option<&'a Txn>,
    came: Arrival,
    /// The task did not get to its end.
    reset: bool,
}

impl Drop for Finished<'_> {
    fn drop(&mut self) {
        if self.reset {
            self.ex.term = self.ex.abandoned();
        }
        access_log::finished(self.w, self.who, self.reached, self.line.as_ref(), &mut self.ex, self.txn, &self.came);
    }
}

/// The stream of one exchange.
#[derive(Clone, Copy)]
pub(super) struct Stream<'a> {
    pub link: &'a Link<Serving>,
    pub id: u32,
    pub inbox: &'a Inbox,
}

impl Stream<'_> {
    /// The next piece of the request body; `None` at its end. Report it with
    /// [`Link::consumed`] when it is on its way to the server.
    async fn next_piece(&self, idle: Idle<'_>) -> Result<Option<Vec<u8>>, BodyError> {
        loop {
            if let Some(piece) = self.inbox.pop() {
                return Ok(Some(piece));
            }
            if self.inbox.has_ended() {
                return Ok(None);
            }
            idle.read(pin!(self.inbox.arrived.wait())).await.map_err(|_| BodyError::Timeout)?;
        }
    }

    fn send_fields(&self, status: u16, fields: &[(Vec<u8>, &[u8])], end: bool) -> Result<(), ()> {
        let status = status.to_string();
        let mut all: Vec<(&[u8], &[u8])> = Vec::with_capacity(fields.len() + 1);
        all.push((b":status", status.as_bytes()));
        all.extend(fields.iter().map(|(n, v)| (n.as_slice(), *v)));
        self.link.conn.borrow_mut().send_headers(self.id, &all, end).map_err(drop)?;
        self.link.flush_soon();
        Ok(())
    }

    /// Ends the response with those of `trailers` that may be passed on.
    async fn end(&self, trailers: impl Iterator<Item = (&[u8], &[u8])>, limit: Idle<'_>) -> Result<(), BodyError> {
        let fields: Vec<(Vec<u8>, &[u8])> =
            trailers.filter(|(n, _)| !is_forbidden_trailer(n)).map(|(n, v)| (n.to_ascii_lowercase(), v)).collect();
        if fields.is_empty() {
            return self.send_data(&[], true, limit).await;
        }
        let fields: Vec<(&[u8], &[u8])> = fields.iter().map(|(n, v)| (n.as_slice(), *v)).collect();
        self.link.conn.borrow_mut().send_headers(self.id, &fields, true).map_err(|_| BodyError::Sink)?;
        self.link.flush_soon();
        Ok(())
    }

    /// Sends response body bytes as the client's window allows. `limit` bounds the wait for
    /// window: a client that grants none must not hold the server connection behind this.
    async fn send_data(&self, mut data: &[u8], end: bool, limit: Idle<'_>) -> Result<(), BodyError> {
        while !data.is_empty() && limit.is_limited() {
            let n = limit.turn(data.len()).await;
            if n == data.len() {
                break;
            }
            self.send_piece(&data[..n], false, limit).await?;
            data = &data[n..];
        }
        self.send_piece(data, end, limit).await
    }

    /// Queues as much of `data` as the client's window allows, and says how much; then
    /// `writable` tells when there is more room. `None` when the stream is over.
    pub fn offer(&self, data: &[u8], end: bool) -> Option<usize> {
        let sent = self.link.conn.borrow_mut().send_data(self.id, data, end).ok()?;
        self.link.flush_soon();
        Some(sent)
    }

    async fn send_piece(&self, mut data: &[u8], end: bool, limit: Idle<'_>) -> Result<(), BodyError> {
        loop {
            let sent = self.offer(data, end).ok_or(BodyError::Sink)?;
            if sent == data.len() {
                return Ok(());
            }
            data = &data[sent..];
            limit.write(pin!(self.inbox.writable.wait())).await.map_err(|_| BodyError::SinkTimeout)?;
        }
    }
}

/// What an HTTP/2 client sends.
struct Http2In<'a> {
    stream: Stream<'a>,
    /// It asks for another protocol, and what it sends is for that one.
    extended: bool,
}

impl Intake for Http2In<'_> {
    fn check(&self, plan: &Plan, _: &Limits) -> Result<(), u16> {
        // (Framing is the connection's business.) A protocol that no server gets to see: an
        // answer to the plain request would be taken for that protocol's connection.
        if self.extended && !plan.upgrade { Err(501) } else { Ok(()) }
    }

    fn inline_body(&mut self, body: BodyKind, most: usize, head: &mut Vec<u8>) -> Inlined {
        let Stream { link, id, inbox } = self.stream;
        if self.extended {
            return Inlined { sent: 0, whole: true };
        }
        // Without a length, a body that is not here to its end waits for `send_body`; so do
        // trailers, which not every server gets.
        let all = inbox.has_ended() && inbox.waiting() <= most && !inbox.has_trailers();
        if body == BodyKind::Chunked && !all {
            return Inlined { sent: 0, whole: false };
        }
        let mut sent = 0;
        while inbox.waiting() > 0 && sent < most
            && let Some(piece) = inbox.pop()
        {
            match body {
                BodyKind::Chunked => chunk(&piece, head),
                _ => head.extend_from_slice(&piece),
            }
            link.consumed(id, inbox, piece.len());
            sent += piece.len();
        }
        if body == BodyKind::Chunked {
            last_chunk(std::iter::empty(), head);
        }
        Inlined { sent: sent as u64, whole: inbox.has_ended() && inbox.waiting() == 0 }
    }

    async fn send_body(
        &mut self,
        server: &ServerConn,
        body: BodyKind,
        sent: u64,
        how: &BodyLimits<'_>,
        arrived: &Cell<u64>,
    ) -> Result<(), BodyError> {
        let Stream { link, id, inbox } = self.stream;
        let mut total = sent;
        while let Some(piece) = self.stream.next_piece(how.idle).await? {
            let n = piece.len();
            total += n as u64;
            arrived.set(total - sent);
            if how.max.is_some_and(|m| total > m) {
                return Err(BodyError::TooLarge);
            }
            let framed = match body {
                BodyKind::Chunked => {
                    let mut f = Vec::with_capacity(n + 16);
                    chunk(&piece, &mut f);
                    f
                }
                _ => piece,
            };
            send(server, Buf::from_vec(framed), how.idle).await?;
            link.consumed(id, inbox, n);
        }
        if body == BodyKind::Chunked {
            let trailers = if how.trailers { inbox.take_trailers() } else { Vec::new() };
            let mut last = Vec::new();
            last_chunk(as_fields(&trailers), &mut last);
            send(server, Buf::from_vec(last), how.idle).await?;
        }
        Ok(())
    }
}

/// `data` as one chunk of a chunked body.
fn chunk(data: &[u8], out: &mut Vec<u8>) {
    out.extend_from_slice(format!("{:x}\r\n", data.len()).as_bytes());
    out.extend_from_slice(data);
    out.extend_from_slice(b"\r\n");
}

fn as_fields(list: &[(Vec<u8>, Vec<u8>)]) -> impl Iterator<Item = (&[u8], &[u8])> {
    list.iter().map(|(n, v)| (n.as_slice(), v.as_slice()))
}

/// What an HTTP/2 client gets.
struct Http2Out<'a> {
    stream: Stream<'a>,
    /// The protocol the stream is asked for.
    extended: Option<&'a Extended>,
    /// The response is complete.
    done: bool,
    /// What the client is told when it is not.
    cut: ErrorCode,
    write_timeout: Duration,
}

impl Http2Out<'_> {
    /// Ends the stream: a response that was cut is reset, and so is a request whose body nobody
    /// waits for any more (RFC 9113 8.1).
    fn close(&self) {
        let Stream { link, id, inbox } = self.stream;
        let body_ended = inbox.has_ended();
        let code = match (self.done, body_ended) {
            (true, true) => return,
            (true, false) => ErrorCode::NO_ERROR,
            (false, _) => self.cut,
        };
        let _ = link.conn.borrow_mut().send_reset(id, code);
        link.flush_soon();
    }
}

impl Outlet for Http2Out<'_> {
    async fn interim(&mut self, _: &[u8]) -> Result<(), Gone> {
        Ok(()) // not passed on: HTTP/2 clients do not wait for 100, and 103 is only advice
    }

    fn start(&mut self, head: &Head<'_>) -> Result<(), ()> {
        let status = head.resp.status;
        let opens = match self.extended {
            Some(e) if head.upgrade && e.is_answered_by(head.resp.headers) => true,
            // For the client any 2xx is the connection it asked for.
            Some(_) if head.upgrade || (200..300).contains(&status) => return Err(()),
            _ => false,
        };
        let mut fields: Vec<(Vec<u8>, &[u8])> = Vec::with_capacity(head.resp.headers.len() + 1);
        crate::head::end_to_end(&head.resp, &head.rules, false, |n, v| fields.push((n.to_ascii_lowercase(), v)));
        let length = match head.body {
            BodyKind::Length(n) => Some(n.to_string().into_bytes()),
            _ => None,
        };
        if opens {
            fields.retain(|(n, _)| n != b"sec-websocket-accept");
        } else if let Some(l) = length.as_deref().or(head.keep_length) {
            fields.push((b"content-length".to_vec(), l));
        }
        let end = !opens && matches!(head.body, BodyKind::None | BodyKind::Length(0));
        self.stream.send_fields(if opens { 200 } else { status }, &fields, end)?;
        self.done = end;
        Ok(())
    }

    async fn relay(&mut self, body: Body<'_>) -> Result<(), BodyError> {
        if self.done {
            return Ok(());
        }
        let Body { server, buf, kind, limits, idle, coding, tap, trailers: _, sent } = body;
        let how = BodyLimits { framing: limits, max: None, idle, trailers: true };
        // A stream without a length is passed on as it comes, not when the encoder is full.
        let flush = matches!(kind, BodyKind::Chunked | BodyKind::UntilClose);
        let mut out = Outflow { stream: self.stream, coding, tap, flush, idle, sent };
        match kind {
            BodyKind::Length(mut left) => {
                while left > 0 {
                    widen(buf, left);
                    fill(server, buf, idle).await?.then_some(()).ok_or(BodyError::Source)?;
                    let b = buf.as_mut().expect("buffer");
                    let n = (b.len() as u64).min(left) as usize;
                    left -= n as u64;
                    out.push(&b.as_slice()[..n], left == 0).await?;
                    b.advance(n);
                }
            }
            BodyKind::Chunked => {
                let mut dec = how.decoder();
                let mut done = false;
                while !done {
                    fill(server, buf, idle).await?.then_some(()).ok_or(BodyError::Source)?;
                    let b = buf.as_mut().expect("buffer");
                    while !b.is_empty() && !done {
                        let d = dec.decode(b.as_slice()).map_err(BodyError::Framing)?;
                        if let Some(r) = d.data.clone().filter(|r| !r.is_empty()) {
                            out.push(&b.as_slice()[r], false).await?;
                        }
                        b.advance(d.consumed);
                        done = d.done;
                        if d.consumed == 0 {
                            break;
                        }
                    }
                }
                out.finish(dec.trailers().map(|h| (h.name, h.value))).await?;
            }
            BodyKind::UntilClose => {
                while fill(server, buf, idle).await? {
                    let b = buf.as_mut().expect("buffer");
                    out.push(b.as_slice(), false).await?;
                    b.advance(b.len());
                }
                out.push(&[], true).await?;
            }
            BodyKind::None => out.push(&[], true).await?,
        }
        self.done = true;
        Ok(())
    }

    async fn tunnel(&mut self, server: &ServerConn, early: &[u8], patience: Patience, pace: &Pace, count: &dyn Fn(Way, u64)) {
        self.cut = ErrorCode::CANCEL; // as a connection that is reset (RFC 8441 5)
        if !early.is_empty() {
            if self.stream.send_data(early, false, patience.client.into()).await.is_err() {
                return;
            }
            count(Way::Down, early.len() as u64);
        }
        let moved = pipe_at(&Tunnel::new(self.stream), server, patience, pace, count).await;
        self.done = moved.end == End::Closed;
    }

    fn refuse(&mut self) -> bool {
        let Stream { link, id, .. } = self.stream;
        let refused = link.conn.borrow_mut().send_reset(id, ErrorCode::REFUSED_STREAM).is_ok();
        link.flush_soon();
        refused
    }

    async fn answer(&mut self, response: Vec<u8>, head_only: bool, pace: &Pace) -> Result<(), Gone> {
        let (mut parsed, limits) = Room::for_own(&response);
        let Ok(Status::Complete { value: resp, head_len }) = parse_response(&response, &limits, parsed.get()) else {
            return Err(Gone);
        };
        let fields: Vec<(Vec<u8>, &[u8])> = resp
            .headers
            .iter()
            .filter(|h| !uniproxy_h1::is_hop_by_hop(h.name))
            .map(|h| (h.name.to_ascii_lowercase(), h.value))
            .collect();
        if self.extended.is_some() && (200..300).contains(&resp.status) {
            return Err(Gone); // see `start`
        }
        let body = &response[head_len..];
        let end = head_only || body.is_empty();
        self.stream.send_fields(resp.status, &fields, end).map_err(|()| Gone)?;
        if !end {
            self.stream.send_data(body, true, Idle::from(self.write_timeout).at(pace, Way::Down)).await.map_err(|_| Gone)?;
        }
        self.done = true;
        Ok(())
    }
}

/// A response body on its way to the client: through the encoder, past the cache, into DATA
/// frames.
struct Outflow<'a, 'w> {
    stream: Stream<'a>,
    coding: Option<&'w mut Coding>,
    tap: Tap<'w>,
    flush: bool,
    idle: Idle<'w>,
    sent: &'w Cell<u64>,
}

impl Outflow<'_, '_> {
    /// Ends the body with `trailers`.
    async fn finish(&mut self, trailers: impl Iterator<Item = (&[u8], &[u8])>) -> Result<(), BodyError> {
        if let Some(c) = &mut self.coding {
            let mut rest = Vec::new();
            c.finish(&mut rest).map_err(|_| BodyError::Source)?;
            self.coding = None;
            self.push(&rest, false).await?;
        }
        self.stream.end(trailers, self.idle).await
    }

    async fn push(&mut self, data: &[u8], end: bool) -> Result<(), BodyError> {
        let coded = match &mut self.coding {
            None => None,
            Some(c) => {
                let mut out = Vec::new();
                let mut r = c.encode(data, &mut out);
                if r.is_ok() && end {
                    r = c.finish(&mut out);
                } else if r.is_ok() && self.flush {
                    r = c.flush(&mut out);
                }
                r.map_err(|_| BodyError::Source)?;
                Some(out)
            }
        };
        let data = coded.as_deref().unwrap_or(data);
        if data.is_empty() && !end {
            return Ok(()); // the encoder keeps it for later
        }
        if let Some(t) = &mut self.tap {
            t(data);
        }
        self.stream.send_data(data, end, self.idle).await?;
        self.sent.set(self.sent.get() + data.len() as u64);
        Ok(())
    }
}

/// Makes sure `buf` holds server bytes, reading for up to `idle`. False at the end of the
/// stream.
async fn fill(server: &ServerConn, buf: &mut Option<Buf>, idle: Idle<'_>) -> Result<bool, BodyError> {
    if !buf.as_ref().expect("buffer").is_empty() {
        return Ok(true);
    }
    if is_full(buf) {
        widen(buf, u64::MAX);
    }
    let mut b = buf.take().expect("buffer");
    b.clear();
    let got = idle.read(pin!(server.recv(b))).await;
    match got {
        Ok((r, b)) => {
            *buf = Some(b);
            r.map(|n| n > 0).map_err(|_| BodyError::Source)
        }
        Err(_) => {
            *buf = Some(rt::buf_pool().get()); // the cancelled read took the old one with it
            Err(BodyError::Timeout)
        }
    }
}
