//! One HTTP/2 request: its fields as the request the rest of the proxy works with, and the
//! client's two sides of its exchange.

use std::rc::Rc;
use std::time::{Duration, Instant};

use uniproxy_buf::Buf;
use uniproxy_core::upstream::Upstream;
use uniproxy_h1::{BodyKind, ChunkedDecoder, Header, Limits, Request, Status, Version, parse_response};
use uniproxy_h2srv::ErrorCode;
use uniproxy_rt::{self as rt, AsyncStream};

use super::{Shared, Signals};
use crate::access_log::{self, LogLine};
use crate::client_conn::ClientConn;
use crate::decide::{self, Memo, Plan};
use crate::exchange::{self, Body, BodyLimits, Coding, Exchange, Gone, Head, Intake, Outlet};
use crate::head::method_from;
use crate::io::{BodyError, Idle, Tap, send};
use crate::reply::Halt;
use crate::service::Worker;

/// The fields of a request, in HTTP/1 terms.
struct Fields {
    method: Vec<u8>,
    target: Vec<u8>,
    /// `host` first (from `:authority`), cookies joined (RFC 9113 8.2.3).
    headers: Vec<(Vec<u8>, Vec<u8>)>,
}

impl Fields {
    /// `None` without a method. (The connection has validated the fields already.)
    fn of(headers: Vec<(Vec<u8>, Vec<u8>)>) -> Option<Fields> {
        let (mut method, mut path, mut authority) = (None, None, None);
        let mut fields = Vec::with_capacity(headers.len() + 1);
        let mut cookies: Vec<Vec<u8>> = Vec::new();
        for (n, v) in headers {
            match n.as_slice() {
                b":method" => method = Some(v),
                b":path" => path = Some(v),
                b":authority" => authority = Some(v),
                b":scheme" | b":protocol" => {}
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
        Some(Fields { method: method?, target: path.unwrap_or_else(|| b"*".to_vec()), headers: fields })
    }

    fn decide(&self, w: &Worker, conn: &Rc<ClientConn>, ended: bool, memo: &mut Memo) -> Result<Plan, Halt> {
        let headers: Vec<Header<'_>> = self.headers.iter().map(|(n, v)| Header { name: n, value: v }).collect();
        let req = Request { method: method_from(&self.method), target: &self.target, version: Version::Http11, headers: &headers };
        // The connection checks the DATA frames against `content-length`.
        let length = headers
            .iter()
            .find(|h| h.name == b"content-length")
            .and_then(|h| std::str::from_utf8(h.value).ok()?.parse::<u64>().ok());
        let body = match (ended, length) {
            (true, _) => BodyKind::None,
            (false, Some(n)) => BodyKind::Length(n),
            (false, None) => BodyKind::Chunked,
        };
        decide::decide(w, conn, &req, body, memo)
    }

    fn log_line(&self) -> LogLine {
        let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
        LogLine { method: text(&self.method), target: text(&self.target), version: "HTTP/2.0".into() }
    }
}

/// Starts serving a request in a task of its own; a reset of the stream ends the task.
pub(super) fn start(sh: &Rc<Shared>, w: &Rc<Worker>, conn: &Rc<ClientConn>, id: u32, headers: Vec<(Vec<u8>, Vec<u8>)>, ended: bool) {
    let Some(fields) = Fields::of(headers) else {
        let _ = sh.conn.borrow_mut().send_reset(id, ErrorCode::PROTOCOL_ERROR);
        return;
    };
    let signals = sh.register(id, ended);
    let (sh2, w, conn) = (sh.clone(), w.clone(), conn.clone());
    let task = rt::spawn(async move {
        serve(&sh2, &w, &conn, id, fields, ended, signals).await;
        sh2.unregister(id);
        sh2.flush_soon();
    });
    if let Some(st) = sh.streams.borrow_mut().get_mut(&id) {
        st.task = Some(task);
    }
}

async fn serve(sh: &Shared, w: &Worker, conn: &Rc<ClientConn>, id: u32, fields: Fields, ended: bool, signals: Signals) {
    let started = rt::now();
    let stream = Stream { sh, id, signals: &signals };
    let mut memo = Memo::default();
    let decided = loop {
        match fields.decide(w, conn, ended, &mut memo) {
            Err(Halt::Verify { list, header }) => memo.verify(w, list, header).await,
            Err(Halt::NeedBody) => match stream.see_body(decide::BODY_SEEN, w.svc.opts.head_timeout).await {
                Ok(body) => memo.body = Some(body),
                Err(_) => break Err(decide::error(w, 408)),
            },
            other => break other,
        }
    };
    let who = memo.client(conn);
    let mut done = Finished {
        w,
        who,
        route: decided.as_ref().ok().map(|p| p.route),
        line: w.log.as_ref().map(|_| fields.log_line()),
        ex: Exchange::new(),
        started,
        reset: true,
    };
    let mut out = Http2Out { stream, done: false, write_timeout: w.svc.opts.write_timeout };
    match decided {
        Ok(plan) => {
            let from = exchange::From { peer: who.peer, first: id == 1, last_server: sh.last_server.get() };
            exchange::run(&mut Http2In(stream), &mut out, plan, from, w, &mut done.ex).await;
            sh.last_server.set(done.ex.server_index.or(sh.last_server.get()));
        }
        Err(Halt::Reply { bytes, delay, .. }) => {
            if let Some(d) = delay {
                rt::sleep(d).await;
            }
            done.ex.answered(&bytes);
            let _ = out.answer(bytes, fields.method == b"HEAD").await;
        }
        Err(Halt::Verify { .. } | Halt::NeedBody) => unreachable!("settled in the loop above"),
    }
    out.close();
    done.reset = false;
}

/// Logs and counts a request when it is over, also when the client resets its stream: that
/// drops the task wherever it waits.
struct Finished<'a> {
    w: &'a Worker,
    who: &'a ClientConn,
    route: Option<usize>,
    line: Option<LogLine>,
    ex: Exchange,
    started: Instant,
    /// The task did not get to its end.
    reset: bool,
}

impl Drop for Finished<'_> {
    fn drop(&mut self) {
        if self.reset {
            self.ex.term = "CD";
        }
        access_log::finished(self.w, self.who, self.route, self.line.as_ref(), &self.ex, self.started);
    }
}

/// The stream of one exchange.
#[derive(Clone, Copy)]
struct Stream<'a> {
    sh: &'a Shared,
    id: u32,
    signals: &'a Signals,
}

impl Stream<'_> {
    /// The next piece of the request body, if it is already here. `Err` once the body has ended.
    /// Report it with [`Shared::consumed`] when it is on its way to the server.
    fn received(&self) -> Result<Option<Vec<u8>>, ()> {
        let mut streams = self.sh.streams.borrow_mut();
        let st = streams.get_mut(&self.id).ok_or(())?;
        match st.body.pop_front() {
            Some(piece) => {
                st.waiting -= piece.len();
                Ok(Some(piece))
            }
            None if st.ended => Err(()),
            None => Ok(None),
        }
    }

    /// The first `max` bytes of the body, once they or its end have arrived. They stay queued.
    async fn see_body(&self, max: usize, limit: Duration) -> Result<Vec<u8>, rt::Elapsed> {
        rt::timeout(limit, async {
            loop {
                let seen: Option<Vec<u8>> = self.sh.streams.borrow().get(&self.id).and_then(|st| {
                    (st.ended || st.waiting >= max).then(|| st.body.iter().flatten().take(max).copied().collect())
                });
                match seen {
                    Some(body) => return body,
                    None => self.signals.data.wait().await,
                }
            }
        })
        .await
    }

    /// The next piece of the request body; `None` at its end.
    async fn next_piece(&self, idle: Idle<'_>) -> Result<Option<Vec<u8>>, BodyError> {
        loop {
            match self.received() {
                Ok(Some(piece)) => return Ok(Some(piece)),
                Err(()) => return Ok(None),
                Ok(None) => idle.run(self.signals.data.wait()).await.map_err(|_| BodyError::Timeout)?,
            }
        }
    }

    fn send_fields(&self, status: u16, fields: &[(Vec<u8>, &[u8])], end: bool) -> Result<(), ()> {
        let status = status.to_string();
        let mut all: Vec<(&[u8], &[u8])> = Vec::with_capacity(fields.len() + 1);
        all.push((b":status", status.as_bytes()));
        all.extend(fields.iter().map(|(n, v)| (n.as_slice(), *v)));
        self.sh.conn.borrow_mut().send_headers(self.id, &all, end).map_err(drop)?;
        self.sh.flush_soon();
        Ok(())
    }

    /// Sends response body bytes as the client's window allows. `limit` bounds the wait for
    /// window: a client that grants none must not hold the server connection behind this.
    async fn send_data(&self, mut data: &[u8], end: bool, limit: Idle<'_>) -> Result<(), BodyError> {
        loop {
            let sent = self.sh.conn.borrow_mut().send_data(self.id, data, end).map_err(|_| BodyError::Sink)?;
            self.sh.flush_soon();
            if sent == data.len() {
                return Ok(());
            }
            data = &data[sent..];
            limit.run(self.signals.writable.wait()).await.map_err(|_| BodyError::SinkTimeout)?;
        }
    }
}

/// What an HTTP/2 client sends.
struct Http2In<'a>(Stream<'a>);

impl Intake for Http2In<'_> {
    fn check(&self, _: &Plan, _: &Limits) -> Result<(), u16> {
        Ok(()) // framing is the connection's business
    }

    fn inline_body(&mut self, length: u64, head: &mut Vec<u8>) -> u64 {
        let mut n = 0u64;
        while n < length
            && let Ok(Some(piece)) = self.0.received()
        {
            head.extend_from_slice(&piece);
            self.0.sh.consumed(self.0.id, piece.len());
            n += piece.len() as u64;
        }
        n
    }

    async fn send_body(&mut self, server: &Upstream, body: BodyKind, sent: u64, limits: &BodyLimits<'_>) -> Result<(), BodyError> {
        let mut total = sent;
        while let Some(piece) = self.0.next_piece(limits.idle).await? {
            let n = piece.len();
            total += n as u64;
            if limits.max.is_some_and(|m| total > m) {
                return Err(BodyError::TooLarge);
            }
            let framed = match body {
                BodyKind::Chunked => {
                    let mut f = format!("{:x}\r\n", piece.len()).into_bytes();
                    f.extend_from_slice(&piece);
                    f.extend_from_slice(b"\r\n");
                    f
                }
                _ => piece,
            };
            send(server, Buf::from_vec(framed), limits.idle).await?;
            self.0.sh.consumed(self.0.id, n);
        }
        if body == BodyKind::Chunked {
            send(server, Buf::from_vec(b"0\r\n\r\n".to_vec()), limits.idle).await?;
        }
        Ok(())
    }
}

/// What an HTTP/2 client gets.
struct Http2Out<'a> {
    stream: Stream<'a>,
    /// The response is complete.
    done: bool,
    write_timeout: Duration,
}

impl Http2Out<'_> {
    /// Ends the stream: a response that was cut is reset, and so is a request whose body nobody
    /// waits for any more (RFC 9113 8.1).
    fn close(&self) {
        let Stream { sh, id, .. } = self.stream;
        let body_ended = sh.streams.borrow().get(&id).is_none_or(|s| s.ended);
        let code = match (self.done, body_ended) {
            (true, true) => return,
            (true, false) => ErrorCode::NO_ERROR,
            (false, _) => ErrorCode::INTERNAL_ERROR,
        };
        let _ = sh.conn.borrow_mut().send_reset(id, code);
        sh.flush_soon();
    }
}

impl Outlet for Http2Out<'_> {
    async fn interim(&mut self, _: &[u8]) -> Result<(), Gone> {
        Ok(()) // not passed on: HTTP/2 clients do not wait for 100, and 103 is only advice
    }

    fn start(&mut self, head: &Head<'_>) -> Result<(), ()> {
        let mut fields: Vec<(Vec<u8>, &[u8])> = Vec::with_capacity(head.resp.headers.len() + 1);
        crate::head::end_to_end(&head.resp, &head.rules, false, |n, v| fields.push((n.to_ascii_lowercase(), v)));
        let length = match head.body {
            BodyKind::Length(n) => Some(n.to_string().into_bytes()),
            _ => None,
        };
        if let Some(l) = length.as_deref().or(head.keep_length) {
            fields.push((b"content-length".to_vec(), l));
        }
        let end = matches!(head.body, BodyKind::None | BodyKind::Length(0));
        self.stream.send_fields(head.resp.status, &fields, end)?;
        self.done = end;
        Ok(())
    }

    async fn relay(&mut self, body: Body<'_>) -> Result<u64, BodyError> {
        if self.done {
            return Ok(0);
        }
        let Body { server, buf, kind, limits, idle, coding, tap } = body;
        // A stream without a length is passed on as it comes, not when the encoder is full.
        let flush = matches!(kind, BodyKind::Chunked | BodyKind::UntilClose);
        let mut out = Outflow { stream: self.stream, coding, tap, flush, idle, sent: 0 };
        match kind {
            BodyKind::Length(mut left) => {
                while left > 0 {
                    fill(server, buf, idle).await?.then_some(()).ok_or(BodyError::Source)?;
                    let b = buf.as_mut().expect("buffer");
                    let n = (b.len() as u64).min(left) as usize;
                    left -= n as u64;
                    out.push(&b.as_slice()[..n], left == 0).await?;
                    b.advance(n);
                }
            }
            BodyKind::Chunked => {
                let mut dec = ChunkedDecoder::new(*limits);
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
                out.push(&[], true).await?;
            }
            BodyKind::UntilClose => {
                while fill(server, buf, idle).await? {
                    let b = buf.as_mut().expect("buffer");
                    out.push(b.as_slice(), false).await?;
                    b.clear();
                }
                out.push(&[], true).await?;
            }
            BodyKind::None => out.push(&[], true).await?,
        }
        let sent = out.sent;
        self.done = true;
        Ok(sent)
    }

    async fn tunnel(&mut self, _: &Upstream, _: &[u8], _: Duration) {
        // Never asked for: HTTP/2 has no Upgrade (RFC 9113 8.6).
    }

    async fn answer(&mut self, response: Vec<u8>, head_only: bool) -> Result<(), Gone> {
        // As many fields as an error file may carry (see `errors::MAX_ERRORFILE_HEADERS`).
        let mut parsed = [Header::default(); 128];
        let Ok(Status::Complete { value: resp, head_len }) = parse_response(&response, &Limits::default(), &mut parsed) else {
            return Err(Gone);
        };
        let fields: Vec<(Vec<u8>, &[u8])> = resp
            .headers
            .iter()
            .filter(|h| !uniproxy_h1::is_hop_by_hop(h.name))
            .map(|h| (h.name.to_ascii_lowercase(), h.value))
            .collect();
        let body = &response[head_len..];
        let end = head_only || body.is_empty();
        self.stream.send_fields(resp.status, &fields, end).map_err(|()| Gone)?;
        if !end {
            self.stream.send_data(body, true, self.write_timeout.into()).await.map_err(|_| Gone)?;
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
    sent: u64,
}

impl Outflow<'_, '_> {
    async fn push(&mut self, data: &[u8], end: bool) -> Result<(), BodyError> {
        let coded = match &mut self.coding {
            None => None,
            Some(c) => {
                let mut out = Vec::new();
                let mut r = c.encoder.encode(data, &mut out);
                if r.is_ok() && end {
                    r = c.encoder.finish(&mut out);
                } else if r.is_ok() && self.flush {
                    r = c.encoder.flush(&mut out);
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
        self.sent += data.len() as u64;
        self.stream.send_data(data, end, self.idle).await
    }
}

/// Makes sure `buf` holds server bytes, reading for up to `idle`. False at the end of the
/// stream.
async fn fill(server: &Upstream, buf: &mut Option<Buf>, idle: Idle<'_>) -> Result<bool, BodyError> {
    if !buf.as_ref().expect("buffer").is_empty() {
        return Ok(true);
    }
    let mut b = buf.take().expect("buffer");
    b.compact();
    match idle.run(server.recv(b)).await {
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
