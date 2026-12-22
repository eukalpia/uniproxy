//! HTTP/1 clients: a connection's requests in a keep-alive loop, and the [`Client`] side of an
//! exchange over it.

use std::rc::Rc;
use std::time::Duration;

use uniproxy_buf::Buf;
use uniproxy_core::pipe::pipe;
use uniproxy_core::upstream::Upstream;
use uniproxy_h1::{BodyKind, Header, Limits, Status, expects_continue, parse_request, request_body};
use uniproxy_rt::{self as rt, AsyncStream};

use crate::access_log::{self, LogLine};
use crate::client_conn::ClientConn;
use crate::decide::{self, Memo, Plan};
use crate::exchange::{self, Body, BodyLimits, Client, Exchange, Gone, Head};
use crate::io::{self, BodyError, HeadError, forward_chunked, forward_encoded, forward_length, forward_until_close, read_head, send_bytes};
use crate::reply::{self, Halt};
use crate::service::Worker;

/// Bodies stream through a buffer of at least this size, and small messages up to it go out in
/// one write with their head.
const STREAM_BUF: usize = 16 * 1024;

/// Serves the requests of one connection until it ends.
pub(crate) async fn serve_connection<C: AsyncStream + 'static>(client: C, conn: ClientConn, w: &Rc<Worker>) {
    let counted = Counted::open(w, &conn);
    let opts = &w.svc.opts;
    let conn = Rc::new(conn);
    let mut buf = Some(rt::small_buf_pool().get());
    // The server this connection used last (`prefer_last_server`).
    let mut last_server: Option<usize> = None;
    let mut first = true;
    loop {
        // Between requests an empty connection keeps only a small buffer.
        if buf.as_ref().is_some_and(|b| b.is_empty() && b.capacity() > 2 * 1024) {
            buf = Some(rt::small_buf_pool().get());
        }
        let limit = if first { opts.head_timeout } else { opts.keepalive_timeout };
        let head_len = match read_head(&client, &mut buf, opts.max_head, limit).await {
            Ok(n) => n,
            Err(HeadError::Closed | HeadError::Truncated | HeadError::Io(_)) => return,
            Err(HeadError::Timeout { started: false }) if !first => return,
            Err(e) => {
                let status = if matches!(e, HeadError::TooLarge) { 431 } else { 408 };
                let _ = send_bytes(&client, w.svc.errors.generated(None, status, &[], true), opts.write_timeout).await;
                return;
            }
        };
        // h2c with prior knowledge: the HTTP/2 preface instead of a request line.
        if first && crate::h2::is_preface(buf.as_ref().expect("buffer").as_slice()) {
            drop(counted);
            let conn = ClientConn { h2: true, ..Rc::unwrap_or_clone(conn) };
            crate::h2::serve_h2(client, buf.take().expect("buffer"), conn, w.clone()).await;
            return;
        }
        let first_request = std::mem::replace(&mut first, false);
        let started = rt::now();
        let head = &buf.as_ref().expect("buffer").as_slice()[..head_len];
        let line = w.log.as_ref().map(|_| LogLine::of_head(head));
        let head_only = head.starts_with(b"HEAD ");
        let mut memo = Memo::default();
        let decided = loop {
            match decide_head(w, &conn, &buf.as_ref().expect("buffer").as_slice()[..head_len], &mut memo) {
                Err(Halt::Verify { list, header }) => memo.verify(w, list, header).await,
                Err(Halt::NeedBody) => match see_body(&client, &mut buf, head_len, w).await {
                    Ok(body) => memo.body = Some(body),
                    Err(Some(status)) => break Err(decide::error(w, status)),
                    Err(None) => return,
                },
                other => break other,
            }
        };
        buf.as_mut().expect("buffer").advance(head_len);

        let who = memo.client(&conn);
        let mut ex = Exchange::new();
        let route = decided.as_ref().ok().map(|p| p.route);
        let keep = match decided {
            Ok(plan) => {
                let mut side = Http1 { io: &client, buf: &mut buf, out: Vec::new(), write_timeout: opts.write_timeout };
                let from = exchange::From { peer: who.peer, first: first_request, last_server };
                let keep = exchange::run(&mut side, plan, from, w, &mut ex).await;
                last_server = ex.server_index.or(last_server);
                keep
            }
            Err(Halt::Reply { bytes, close, delay }) => {
                if let Some(d) = delay {
                    rt::sleep(d).await;
                }
                ex.answered(&bytes);
                let mut side = Http1 { io: &client, buf: &mut buf, out: Vec::new(), write_timeout: opts.write_timeout };
                side.answer(bytes, head_only).await.is_ok() && !close
            }
            Err(Halt::Verify { .. } | Halt::NeedBody) => unreachable!("settled in the loop above"),
        };
        access_log::finished(w, who, route, line.as_ref(), &ex, started);
        // Under pressure (a loop lags), idle keep-alive connections are not kept: closing
        // after the response sheds load without refusing anyone.
        if !keep || rt::shutdown_requested() || rt::overload::level() >= rt::overload::Level::Pressure {
            return;
        }
    }
}

/// Waits for the beginning of the body, for rules that look at it. `Err` is the status to refuse
/// with, or `None` when the client has gone.
async fn see_body<C: AsyncStream>(client: &C, buf: &mut Option<Buf>, head_len: usize, w: &Worker) -> Result<Vec<u8>, Option<u16>> {
    let mut fields = [Header::default(); 101];
    let head = &buf.as_ref().expect("buffer").as_slice()[..head_len];
    let Ok(Status::Complete { value: req, .. }) = parse_request(head, &w.svc.limits, &mut fields) else { return Err(Some(400)) };
    let body = request_body(&req).map_err(|e| Some(e.status_code()))?;
    // A client that waits for a 100 would wait for us, and we for it.
    let waits = expects_continue(req.headers) && buf.as_ref().is_some_and(|b| b.len() == head_len);
    let limit = w.svc.opts.head_timeout;
    if waits {
        send_bytes(client, b"HTTP/1.1 100 Continue\r\n\r\n".to_vec(), limit).await.map_err(|_| None)?;
    }
    io::peek_body(client, buf, head_len, body, decide::BODY_SEEN, &w.svc.limits, limit).await.map_err(|e| match e {
        BodyError::Framing(_) | BodyError::TooLarge => Some(400),
        BodyError::Timeout => Some(408),
        BodyError::Source | BodyError::Sink | BodyError::SinkTimeout => None,
    })
}

/// Parses one request head and decides it. Synchronous: everything borrowed from the buffer
/// is owned by the result before anything waits.
fn decide_head(w: &Worker, conn: &Rc<ClientConn>, head: &[u8], memo: &mut Memo) -> Result<Plan, Halt> {
    let mut fields = [Header::default(); 101];
    let req = match parse_request(head, &w.svc.limits, &mut fields) {
        Ok(Status::Complete { value, .. }) => value,
        Ok(Status::Partial) => return Err(decide::error(w, 400)),
        Err(e) => return Err(decide::error(w, e.status_code())),
    };
    let body = request_body(&req).map_err(|e| decide::error(w, e.status_code()))?;
    decide::decide(w, conn, &req, body, memo)
}

/// A client connection counted in the statistics while it is open.
pub(crate) struct Counted {
    w: Rc<Worker>,
    frontend: uniproxy_stats::FrontendId,
}

impl Counted {
    pub(crate) fn open(w: &Rc<Worker>, conn: &ClientConn) -> Counted {
        let frontend = w.frontend(conn);
        w.stats.frontend(frontend).connection_opened(w.svc.stats.now_ms());
        Counted { w: w.clone(), frontend }
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        self.w.stats.frontend(self.frontend).connection_closed();
    }
}

/// The client side of one HTTP/1 exchange.
struct Http1<'a, C> {
    io: &'a C,
    /// Bytes received and not used yet: the request body, then the next request.
    buf: &'a mut Option<Buf>,
    /// The response head, until the first body bytes go out with it.
    out: Vec<u8>,
    write_timeout: Duration,
}

impl<C> Http1<'_, C> {
    fn received(&self) -> &[u8] {
        self.buf.as_ref().expect("buffer").as_slice()
    }
}

impl<C: AsyncStream> Client for Http1<'_, C> {
    fn check(&self, plan: &Plan, limits: &Limits) -> Result<(), u16> {
        // Malformed chunked framing that is already here is refused before any server hears
        // of the request.
        let framing_ok = plan.body != BodyKind::Chunked || io::chunked_prefix_ok(self.received(), limits);
        // A client must not send anything after an Upgrade request before the 101 (RFC 6455
        // 4.1). Bytes already here would either be read as a pipelined request or be tunnelled
        // unparsed after a 101, past every rule: refuse, as HAProxy does.
        let upgrade_ok = !plan.upgrade || self.received().is_empty();
        if framing_ok && upgrade_ok { Ok(()) } else { Err(400) }
    }

    fn inline_body(&mut self, length: u64, head: &mut Vec<u8>) -> u64 {
        let b = self.buf.as_mut().expect("buffer");
        let n = (b.len() as u64).min(length) as usize;
        if n > STREAM_BUF {
            return 0;
        }
        head.extend_from_slice(&b.as_slice()[..n]);
        b.advance(n);
        n as u64
    }

    fn body_started(&self) -> bool {
        !self.received().is_empty()
    }

    async fn send_body(&mut self, server: &Upstream, body: BodyKind, sent: u64, limits: &BodyLimits<'_>) -> Result<(), BodyError> {
        if self.buf.as_ref().is_some_and(|b| b.capacity() < STREAM_BUF) {
            let small = self.buf.take().expect("buffer");
            *self.buf = Some(io::grow(small, STREAM_BUF));
        }
        match body {
            BodyKind::Length(n) => forward_length(self.io, server, self.buf, n - sent, limits.idle, None).await.map(drop),
            BodyKind::Chunked => forward_chunked(self.io, server, self.buf, limits.framing, limits.max, limits.idle, None).await.map(drop),
            BodyKind::None | BodyKind::UntilClose => Ok(()),
        }
    }

    async fn interim(&mut self, head: &[u8]) -> Result<(), Gone> {
        send_bytes(self.io, head.to_vec(), self.write_timeout).await.map_err(|_| Gone)
    }

    fn start(&mut self, head: &Head<'_>) -> Result<(), ()> {
        self.out = Vec::with_capacity(512);
        crate::head::response_head(head, &mut self.out);
        Ok(())
    }

    async fn relay(&mut self, body: Body<'_>) -> Result<u64, BodyError> {
        let Body { server, buf, kind, limits, idle, coding, mut tap } = body;
        let mut out = std::mem::take(&mut self.out);
        // Body bytes that are already here go out with the head: one write for small responses.
        let mut left = kind;
        if let BodyKind::Length(n) = kind
            && coding.is_none()
        {
            let b = buf.as_mut().expect("buffer");
            let take = (b.len() as u64).min(n) as usize;
            if take <= STREAM_BUF {
                out.extend_from_slice(&b.as_slice()[..take]);
                if let Some(t) = &mut tap {
                    t(&b.as_slice()[..take]);
                }
                b.advance(take);
                left = BodyKind::Length(n - take as u64);
            }
        }
        let written = out.len() as u64;
        send_bytes(self.io, out, idle).await?;
        let rest = match (left, coding) {
            (kind, Some(c)) => forward_encoded(server, self.io, buf, kind, limits, &mut c.encoder, idle, tap).await?,
            (BodyKind::None | BodyKind::Length(0), None) => 0,
            (BodyKind::Length(n), None) => forward_length(server, self.io, buf, n, idle, tap).await?,
            (BodyKind::Chunked, None) => forward_chunked(server, self.io, buf, limits, None, idle, tap).await?,
            (BodyKind::UntilClose, None) => forward_until_close(server, self.io, buf, idle, tap).await?,
        };
        Ok(written + rest)
    }

    async fn tunnel(&mut self, server: &Upstream, early: &[u8], idle: Duration) {
        let mut out = std::mem::take(&mut self.out);
        out.extend_from_slice(early);
        if send_bytes(self.io, out, idle).await.is_err() {
            return;
        }
        let pending = self.received().to_vec();
        if !pending.is_empty() && send_bytes(server, pending, idle).await.is_err() {
            return;
        }
        pipe(self.io, server, idle).await;
    }

    async fn answer(&mut self, mut response: Vec<u8>, head_only: bool) -> Result<(), Gone> {
        if head_only {
            response.truncate(reply::head_len(&response));
        }
        send_bytes(self.io, response, self.write_timeout).await.map_err(|_| Gone)
    }
}
