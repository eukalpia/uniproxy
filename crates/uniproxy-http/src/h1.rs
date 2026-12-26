//! HTTP/1 clients: a connection's requests in a keep-alive loop, and the client's two sides of
//! an exchange over it.

use std::cell::{Cell, RefCell};
use std::future::Future;
use std::pin::pin;
use std::rc::Rc;
use std::time::{Duration, Instant};

use uniproxy_buf::Buf;
use uniproxy_core::pace::{Pace, Way};
use uniproxy_core::pipe::{Patience, pipe_at};
use uniproxy_h1::{BodyKind, H1Error, Header, Limits, Method, Request, Response, Status, Version, expects_continue, parse_request, request_body};
use uniproxy_route::RouteId;
use uniproxy_rt::{self as rt, AsyncStream, Leaving};

use crate::access_log::{self, LogLine, Reached};
use crate::bad_message;
use crate::client_conn::{ClientConn, Speaks};
use crate::decide::{self, Broken, Follows, Memo, Plan, Waiting};
use crate::exchange::{self, Body, Exchange, Gone, Head, Inlined, Intake, Outlet, Source};
use crate::fields::Room;
use crate::frontend::FrontId;
use crate::files::{Quick, post_parts, send_file, send_parts};
use crate::io::{self, WORTH_A_PIPE, BodyError, BodyLimits, HeadError, Idle, forward_chunked, forward_encoded, forward_length, forward_until_close, read_head_soon, send, send_bytes};
use crate::reply::{self, Halt, Over, OwnReply, Shared};
use crate::server_conn::ServerConn;
use crate::service::Worker;
use crate::timeline::Arrival;

/// Bodies stream through a buffer of at least this size, and small messages up to it go out in
/// one write with their head.
const STREAM_BUF: usize = 16 * 1024;

/// A connection, and what it carries while it rests.
pub(crate) struct Line<C> {
    client: C,
    conn: Rc<ClientConn>,
    counted: Counted,
    /// What has been read from it and not used yet. A connection that rests has none.
    buf: Option<Buf>,
    leaving: Leaving,
    /// The number of the server it used last (`prefer_last_server`).
    last_server: Option<u64>,
    /// When the last request was over.
    last: Option<Instant>,
    /// Its requests, counted.
    stream: u64,
    /// Since when it waits for the next request.
    waits: Option<Instant>,
}

/// Why a connection does not go on with requests.
pub(crate) enum Pause {
    /// The client has not sent anything for a while.
    Rests,
    /// It is HTTP/2.
    Http2,
    Over,
}

/// Serves the requests of one connection until it ends. `early`: what has been read from it.
pub(crate) async fn serve_connection<C: AsyncStream + 'static>(client: C, early: Option<Buf>, conn: ClientConn, w: &Rc<Worker>) {
    let (counted, leaving) = (Counted::open(w, &conn), client.leaving());
    let mut l = Line { client, conn: Rc::new(conn), counted, buf: early, leaving, last_server: None, last: None, stream: 0, waits: None };
    loop {
        // Boxed: the state is large, and a connection that rests does not carry it. `l` is in there
        // meanwhile: what a request needs is in one place.
        let requests = Box::pin(async move {
            let how = serve_requests(&mut l, w).await;
            (l, how)
        });
        let how;
        (l, how) = requests.await;
        match how {
            Pause::Rests => {}
            Pause::Http2 => {
                let Line { client, conn, counted, buf, .. } = l;
                drop(counted);
                let conn = ClientConn { speaks: Speaks::Http2, ..Rc::unwrap_or_clone(conn) };
                Box::pin(crate::h2::serve_h2(client, buf.expect("buffer"), conn, w.clone())).await;
                return;
            }
            Pause::Over => {
                if l.client.has_posted() {
                    // The client has ended its side, and still waits for the last answer.
                    _ = rt::timeout(w.svc.opts.write_timeout, l.client.settle()).await;
                }
                return;
            }
        }
        if let Ok((read, buf)) = rt::timeout(l.patience(w), l.client.recv_first(|| rt::small_buf_pool().get())).await {
            if !matches!(read, Ok(n) if n > 0) {
                return;
            }
            l.buf = Some(buf);
        }
    }
}

impl<C> Line<C> {
    /// How long it may go on waiting for the next request to begin.
    fn patience(&self, w: &Worker) -> Duration {
        let limit = if self.last.is_none() { w.svc.opts.head_timeout } else { w.svc.opts.keepalive_timeout };
        limit.saturating_sub(self.waits.map_or(Duration::ZERO, |since| rt::now().saturating_duration_since(since)))
    }
}

/// Serves requests as long as they come one after the other.
pub(crate) async fn serve_requests<C: AsyncStream + 'static>(l: &mut Line<C>, w: &Rc<Worker>) -> Pause {
    let opts = &w.svc.opts;
    let mut timer = rt::Timer::default();
    loop {
        // Between requests an empty connection keeps only a small buffer.
        l.buf = l.buf.take().filter(|b| !b.is_empty() || b.capacity() <= 2 * 1024);
        l.waits.get_or_insert_with(rt::now);
        let patience = l.patience(w);
        let Line { client, conn, buf, leaving, last_server, last, stream, waits, .. } = &mut *l;
        let (client, conn, first) = (&*client, &*conn, last.is_none());
        let began = Cell::new(None);
        // The time for the first head runs from the beginning of the connection, and not from its first byte.
        let head = (!first).then_some(opts.head_timeout);
        let read = match read_head_soon(client, buf, opts.max_head, (patience, head), &began, &mut timer).await {
            Ok(None) => return Pause::Rests,
            Ok(Some(n)) => Ok(n),
            Err(e) => Err(e),
        };
        *waits = None;
        *stream += 1;
        let mut came = Arrival::new(w, conn, *stream, *last, began.get().unwrap_or_else(rt::now), None);
        let head_len = match read {
            Ok(n) => n,
            Err(HeadError::Closed | HeadError::Io(_)) => return Pause::Over,
            Err(HeadError::Timeout { started: false }) if !first => return Pause::Over,
            Err(e) => {
                let (status, term) = match e {
                    HeadError::TooLarge => (431, "PR"),
                    HeadError::Truncated => (400, "CR"),
                    _ => (408, "cR"),
                };
                let page = w.svc.errors.generated(None, status, &[], true);
                let sent = buf.as_ref().map_or(0, Buf::len);
                let line = w.log.as_ref().filter(|_| sent > 0).map(|_| LogLine::unread());
                let mut ex = Exchange::new(sent);
                ex.answered(&page);
                ex.term = term;
                let nowhere = Reached { site: None, route: None };
                access_log::finished(w, conn, nowhere, line.as_ref(), &mut ex, None, &came);
                if term != "CR" && send_bytes(client, page, opts.write_timeout).await.is_ok() {
                    io::linger(client).await;
                }
                return Pause::Over;
            }
        };
        came.read = Some(rt::now());
        // h2c with prior knowledge: the HTTP/2 preface instead of a request line. The listener's
        // `proto` decides before anything else: `h1` refuses the preface, `h2` refuses a request line.
        // Over TLS the handshake has settled the protocol (RFC 9113 3.3), and it was not this one.
        let preface = first && crate::h2::is_preface(buf.as_ref().expect("buffer").as_slice());
        let refused = match conn.proto {
            Some(uniproxy_config::model::HttpProto::H1) => preface,
            Some(uniproxy_config::model::HttpProto::H2) => first && !preface,
            None => preface && conn.tls.is_some(),
        };
        if refused {
            let page = w.svc.errors.generated(None, 400, &[], true);
            if send_bytes(client, page, opts.write_timeout).await.is_ok() {
                io::linger(client).await;
            }
            return Pause::Over;
        }
        if preface && w.svc.opts.h2_enabled {
            return Pause::Http2;
        }
        conn.session.count_request();
        let head = &buf.as_ref().expect("buffer").as_slice()[..head_len];
        // (The parser lets one empty line be before a request.)
        let head = head.strip_prefix(b"\r\n").unwrap_or(head);
        let line = w.log.as_ref().map(|_| LogLine::of_head(head));
        let head_only = head.starts_with(b"HEAD ");
        let mut memo = Memo::new(came);
        memo.quick = true;
        let mut asked = Asked { w, conn, client, leaving: &mut *leaving, buf: &mut *buf, head_len, sent_continue: false };
        let decided = match asked.decide(&mut memo) {
            Ok(plan) => Ok(plan),
            Err(Halt::Over(over)) => Err(over),
            // Boxed: few requests wait, and every connection would carry the state of it.
            Err(halt) => match Box::pin(decide::settle(&mut asked, halt, &mut memo, w)).await {
                Some(decided) => decided,
                None => return Pause::Over,
            },
        };
        buf.as_mut().expect("buffer").advance(head_len);

        let who = memo.client(conn);
        let mut ex = Exchange::new(head_len);
        let route = match &decided {
            Ok(plan) => Some(plan.route),
            Err(Over::File(file)) => Some(file.route),
            Err(_) => None,
        };
        let reached = Reached { site: memo.site, route };
        let case = memo.site.map_or(&[][..], |site| &w.svc.site_ext[site.index()].options.h1_case_client);
        let mut out = Http1Out { io: client, head: Vec::new(), last: false, write_timeout: opts.write_timeout, case };
        let keep = match decided {
            Ok(plan) => {
                let mut inn = Http1In { io: client, buf: &mut *buf };
                let from = exchange::From { peer: who.peer, client: who.as_client(), session: &conn.session, via: who.via.is_some(), first, last_server: *last_server };
                // Boxed: its state is large, and a connection that rests would carry it.
                let run = rt::boxed(|| exchange::run(&mut inn, &mut out, plan, from, &mut *leaving, w, &mut ex));
                let kept = conn.session.unless_killed(pin!(run)).await;
                let keep = kept.unwrap_or_else(|| {
                    ex.term = ex.abandoned();
                    false
                });
                *last_server = ex.served_by.or(*last_server);
                keep
            }
            Err(Over::File(file)) => {
                let close = file.close || conn.session.stops(opts.close_spread);
                ex.status = file.entry.whole.status;
                ex.stages.answered = Some(rt::now());
                let sent = conn.session.unless_killed(pin!(out.file(&file, reached, who, close, w, &ex.bytes_out))).await;
                // HAProxy: "the session was locally processed and was not passed to a server".
                ex.term = match sent {
                    Some(Ok(())) => "LR",
                    Some(Err(BodyError::SinkTimeout)) => "cD",
                    _ => "CD",
                };
                matches!(sent, Some(Ok(()))) && !close
            }
            Err(Over::Part(how)) => {
                conn.session.part(how);
                ex.parted();
                access_log::finished(w, who, reached, line.as_ref(), &mut ex, memo.txn(), &came);
                return Pause::Over;
            }
            Err(Over::Reply(OwnReply { mut bytes, shared, denied, mut close, delay, cached, pace })) => {
                if let Some(d) = delay {
                    // (A client that leaves gives up its place.)
                    stays(leaving, d).await;
                }
                if !close && conn.session.stops(opts.close_spread) {
                    crate::head::insert_header(&mut bytes, b"connection", b"close");
                    close = true;
                }
                crate::head::adjust_case(&mut bytes, out.case);
                ex.answered(&bytes);
                if delay.is_some() {
                    ex.term = "PT";
                }
                if let Some(b) = &shared
                    && !head_only
                {
                    ex.bytes_out.set(ex.bytes_out.get() + b.len() as u64);
                }
                (ex.cached, ex.cache, ex.denied) = (cached, cached.then_some(uniproxy_cache::Status::Hit), denied);
                // The body nobody asked for must not be taken for the next request.
                out.answer_shared(bytes, shared, head_only, &pace).await.is_ok()
                    && !close
                    && skip_body(client, buf, memo.follows, w).await
            }
        };
        access_log::finished(w, who, reached, line.as_ref(), &mut ex, memo.txn(), &came);
        let now = rt::now();
        *last = Some(now);
        conn.session.rests(now);
        // A connection ends only after an answer that says so: the client may have sent its next
        // request already. That holds for a graceful shutdown (the next answer says it), and a
        // loop that lags ends none at all: the clients would only come back, which costs more.
        if !keep {
            // (What is left of the handshake would break the connection off under the answer.)
            if let Some(pending) = conn.pending() {
                pending.finish().await;
            }
            let unread = (memo.follows.is_some() && !ex.request_read) || buf.as_ref().is_some_and(|b| !b.is_empty());
            if unread {
                io::linger(client).await;
            }
            return Pause::Over;
        }
    }
}

/// A request whose head, the first `head_len` bytes of `buf`, is being decided.
struct Asked<'a, C> {
    w: &'a Worker,
    conn: &'a Rc<ClientConn>,
    client: &'a C,
    leaving: &'a mut Leaving,
    buf: &'a mut Option<Buf>,
    head_len: usize,
    sent_continue: bool,
}

impl<C> Asked<'_, C> {
    fn head(&self) -> &[u8] {
        &self.buf.as_ref().expect("buffer").as_slice()[..self.head_len]
    }
}

impl<C: AsyncStream> Waiting for Asked<'_, C> {
    fn decide(&self, memo: &mut Memo) -> Result<Plan, Halt> {
        memo.sent_continue |= self.sent_continue;
        decide_head(self.w, self.conn, self.head(), memo)
    }

    async fn pause(&mut self, time: Duration) -> Result<(), Broken> {
        if stays(self.leaving, time).await { Ok(()) } else { Err(Broken::Gone) }
    }

    async fn unless_gone<T>(&mut self, work: impl Future<Output = T>) -> Result<T, Broken> {
        let mut work = pin!(work);
        self.leaving.unless(work.as_mut()).await.ok_or(Broken::Gone)
    }

    async fn body(&mut self, enough: usize, most: Option<u64>, time: Duration) -> Result<Vec<u8>, Broken> {
        let limits = &self.w.svc.limits;
        let mut fields = Room::within(self.head(), limits);
        let Ok(Status::Complete { value: req, .. }) = parse_request(self.head(), limits, fields.get()) else { return Err(Broken::Refused(400)) };
        let body = request_body(&req).map_err(|e| Broken::Refused(e.status_code()))?;
        // A client that waits for a 100 would wait for us, and we for it (HTTP/1.1 only, once).
        if !self.sent_continue
            && req.version == uniproxy_h1::Version::Http11
            && expects_continue(req.headers)
            && self.buf.as_ref().is_some_and(|b| b.len() == self.head_len)
        {
            let go_on = b"HTTP/1.1 100 Continue\r\n\r\n".to_vec();
            send_bytes(self.client, go_on, self.w.svc.opts.head_timeout).await.map_err(|_| Broken::Gone)?;
            self.sent_continue = true;
        }
        io::peek_body(self.client, self.buf, self.head_len, body, enough, most, limits, time).await.map_err(|e| match e {
            BodyError::TooLarge => Broken::Refused(413),
            BodyError::Framing(_) | BodyError::Coding => Broken::Refused(400),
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
    let named = implied_host(&req);
    let req = named.as_deref().map_or(req, |headers| Request { headers, ..req });
    let body = request_body(&req).map_err(|e| refused(w, conn, head, e))?;
    // Some between the client and us may not know of such a body, and take it for a request.
    if req.version == Version::Http10
        && !matches!(body, BodyKind::None | BodyKind::Length(0))
        && matches!(req.method, Method::Get | Method::Head | Method::Delete)
        && !w.svc.opts.http10_payload
    {
        return Err(decide::error(w, 413));
    }
    memo.follows = (body != BodyKind::None).then(|| Follows { framing: body, waits: expects_continue(req.headers) });
    decide::decide(w, conn, &req, body, memo)
}

/// The fields with the `Host` that an absolute target of HTTP/1.0 stands for, when none is there
/// (RFC 9112 3.2.2; HAProxy adds it as well). The rules, the log, the cache and the server then see the
/// host that the site is found with.
fn implied_host<'a>(req: &Request<'a, 'a>) -> Option<Vec<Header<'a>>> {
    if req.version != Version::Http10 || req.headers.iter().any(|h| h.name.eq_ignore_ascii_case(b"host")) {
        return None;
    }
    let host = crate::head::split_target(req.target).0?;
    Some(std::iter::once(Header { name: b"host", value: host }).chain(req.headers.iter().copied()).collect())
}

fn refused(w: &Worker, conn: &ClientConn, head: &[u8], error: H1Error) -> Halt {
    bad_message::request(w, conn, head, error);
    decide::error(w, error.status_code())
}

/// A client connection counted in the statistics while it is open.
pub(crate) struct Counted {
    w: Rc<Worker>,
    front: FrontId,
}

impl Counted {
    pub(crate) fn open(w: &Rc<Worker>, conn: &ClientConn) -> Counted {
        w.counters(conn.front).connection_opened(w.svc.stats.now_ms());
        Counted { w: w.clone(), front: conn.front }
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        self.w.counters(self.front).connection_closed();
    }
}

/// What an HTTP/1 client sends.
struct Http1In<'a, C> {
    io: &'a C,
    /// Bytes received and not used yet: the request body, then the next request.
    buf: &'a mut Option<Buf>,
}

impl<C> Http1In<'_, C> {
    fn received(&self) -> &[u8] {
        self.buf.as_ref().expect("buffer").as_slice()
    }
}

impl<C: AsyncStream> Intake for Http1In<'_, C> {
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

    fn inline_body(&mut self, body: BodyKind, most: usize, head: &mut Vec<u8>) -> Inlined {
        const NOTHING: Inlined = Inlined { sent: 0, whole: false };
        let b = self.buf.as_mut().expect("buffer");
        match body {
            BodyKind::None | BodyKind::UntilClose => Inlined { sent: 0, whole: true },
            BodyKind::Length(length) => {
                let n = (b.len() as u64).min(length) as usize;
                if n > most {
                    return NOTHING;
                }
                head.extend_from_slice(&b.as_slice()[..n]);
                b.advance(n);
                Inlined { sent: n as u64, whole: n as u64 == length }
            }
            BodyKind::Chunked => match io::whole_chunked(b.as_slice(), most) {
                Some((data, used)) => {
                    if !data.is_empty() {
                        head.extend_from_slice(format!("{:x}\r\n", data.len()).as_bytes());
                        head.extend_from_slice(&data);
                        head.extend_from_slice(b"\r\n");
                    }
                    io::last_chunk(std::iter::empty(), head);
                    b.advance(used);
                    Inlined { sent: data.len() as u64, whole: true }
                }
                None => NOTHING,
            },
        }
    }

    async fn send_body<T: AsyncStream>(
        &mut self,
        server: &T,
        body: BodyKind,
        sent: u64,
        how: &BodyLimits<'_>,
        arrived: &Cell<u64>,
    ) -> Result<(), BodyError> {
        let mut count = |data: &[u8]| arrived.set(arrived.get() + data.len() as u64);
        if self.buf.as_ref().is_some_and(|b| b.capacity() < STREAM_BUF) {
            let small = self.buf.take().expect("buffer");
            *self.buf = Some(io::grow(small, STREAM_BUF));
        }
        match body {
            BodyKind::Length(n) => forward_length(self.io, server, self.buf, n - sent, how.idle, Some(&mut count)).await,
            BodyKind::Chunked => forward_chunked(self.io, server, self.buf, how, Some(&mut count)).await,
            BodyKind::None | BodyKind::UntilClose => Ok(()),
        }
    }
}

/// Counts the bytes that go to a client as they go.
struct Counting<'a, C> {
    io: &'a C,
    sent: &'a Cell<u64>,
}

impl<C: AsyncStream> AsyncStream for Counting<'_, C> {
    async fn recv(&self, buf: Buf) -> (std::io::Result<usize>, Buf) {
        self.io.recv(buf).await
    }

    async fn send_all(&self, buf: Buf) -> (std::io::Result<()>, Buf) {
        let all = buf.len();
        let (done, rest) = self.io.send_all(buf).await;
        self.sent.set(self.sent.get() + all.saturating_sub(rest.len()) as u64);
        (done, rest)
    }

    fn may_post(&self, n: usize) -> bool {
        self.io.may_post(n)
    }

    fn post(&self, buf: Buf) -> Result<(), Buf> {
        let n = buf.len() as u64;
        self.io.post(buf)?;
        self.sent.set(self.sent.get() + n);
        Ok(())
    }

    async fn shutdown_write(&self) -> std::io::Result<()> {
        self.io.shutdown_write().await
    }

    async fn send_parts(&self, parts: [&[u8]; 2]) -> std::io::Result<usize> {
        self.count(self.io.send_parts(parts).await)
    }

    fn takes_pipes(&self) -> bool {
        self.io.takes_pipes()
    }

    async fn drain(&self, pipe: &mut rt::Pipe) -> std::io::Result<usize> {
        self.count(self.io.drain(pipe).await)
    }

    async fn send_file(&self, head: &[u8], file: &uniproxy_rt::file::File, at: u64, most: usize) -> std::io::Result<usize> {
        self.count(self.io.send_file(head, file, at, most).await)
    }
}

impl<C> Counting<'_, C> {
    fn count(&self, done: std::io::Result<usize>) -> std::io::Result<usize> {
        self.sent.set(self.sent.get() + *done.as_ref().unwrap_or(&0) as u64);
        done
    }
}

/// As many heads wait to be sent at a time, when the thread handles many requests in one turn.
const SPARES: usize = 128;

thread_local! {
    /// Where the thread writes the next heads, so that not each one asks for memory.
    static SPARE: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
}

/// Room for a head.
fn room() -> Vec<u8> {
    SPARE.with_borrow_mut(Vec::pop).unwrap_or_else(|| Vec::with_capacity(512))
}

/// `head` has been sent.
fn spare(mut head: Vec<u8>) {
    if (1..=4 * 1024).contains(&head.capacity()) {
        head.clear();
        SPARE.with_borrow_mut(|spare| {
            if spare.len() < SPARES {
                spare.push(head);
            }
        });
    }
}

/// What an HTTP/1 client gets.
struct Http1Out<'a, C> {
    io: &'a C,
    /// `h1_case_client` of the site.
    case: &'a [String],
    /// The response head, until the first body bytes go out with it.
    head: Vec<u8>,
    /// The connection ends after this response: it must be known when all of it is gone.
    last: bool,
    write_timeout: Duration,
}

impl<C: AsyncStream> Http1Out<'_, C> {
    async fn file(&mut self, file: &Quick, at: Reached, who: &ClientConn, close: bool, w: &Worker, sent: &Cell<u64>) -> Result<(), BodyError> {
        let (mut head, router) = (room(), &w.svc.router);
        let site = at.site.expect("a file has a site");
        let rules = [&router.site_config(site).response_headers, &router.route_config(RouteId::from_index(file.route)).response_headers];
        file.head(rules, w.svc.alternative(who, site.index()), close, &mut head);
        crate::head::adjust_case(&mut head, self.case);
        let (to, body, mut left) = (&Counting { io: self.io, sent }, file.body(), &head[..]);
        let posted = !close && body.in_memory().is_some_and(|bytes| post_parts(to, [left, bytes]));
        if !posted && !send_file(to, &mut left, &body, file.idle).await? {
            send_parts(to, [left, body.in_memory().unwrap_or_default()], file.idle).await?;
        }
        spare(head);
        Ok(())
    }

    async fn answer_shared(
        &mut self,
        response: Vec<u8>,
        body: Option<Shared>,
        head_only: bool,
        pace: &Pace,
    ) -> Result<(), Gone> {
        let Some(body) = body.filter(|_| !head_only) else {
            return self.answer(response, head_only, pace).await;
        };
        if pace.limits(Way::Down) {
            send_bytes(self.io, response, self.write_timeout).await.map_err(|_| Gone)?;
            let slowly = Idle::from(self.write_timeout).at(pace, Way::Down);
            let mut rest = &body[..];
            while !rest.is_empty() {
                let n = slowly.turn(rest.len()).await;
                send_parts(self.io, [&rest[..n], &[]], slowly).await.map_err(|_| Gone)?;
                rest = &rest[n..];
            }
            return Ok(());
        }
        send_parts(self.io, [&response, &body], Idle::from(self.write_timeout)).await.map_err(|_| Gone)
    }
}

impl<C: AsyncStream> Outlet for Http1Out<'_, C> {
    fn takes_pipes(&self) -> bool {
        self.io.takes_pipes()
    }

    async fn interim(&mut self, head: &Response<'_, '_>) -> Result<(), Gone> {
        let mut bytes = Vec::with_capacity(256);
        crate::head::interim_head(head, &mut bytes);
        send_bytes(self.io, bytes, self.write_timeout).await.map_err(|_| Gone)
    }

    async fn early_hints(&mut self, groups: &[Vec<(Vec<u8>, Vec<u8>)>]) -> Result<(), Gone> {
        for group in groups {
            let mut bytes = Vec::with_capacity(256);
            crate::head::early_hint_head(group, &mut bytes);
            send_bytes(self.io, bytes, self.write_timeout).await.map_err(|_| Gone)?;
        }
        Ok(())
    }

    fn start(&mut self, head: &Head<'_>) -> Result<(), ()> {
        self.head = room();
        self.last = head.close;
        crate::head::response_head(head, &mut self.head);
        crate::head::adjust_case(&mut self.head, self.case);
        Ok(())
    }

    async fn relay(&mut self, body: Body<'_>) -> Result<(), BodyError> {
        let Body { source, buf, kind, limits, idle, coding, mut tap, trailers, sent } = body;
        let to = &Counting { io: self.io, sent };
        let mut out = std::mem::take(&mut self.head);
        // A file goes with its head, in the way that costs least.
        if let (Source::Files(file), BodyKind::Length(_), None, false) = (&source, kind, &coding, idle.is_limited()) {
            let mut head = &out[..];
            if send_file(to, &mut head, file, idle).await? {
                spare(out);
                return Ok(());
            }
            if let Some(bytes) = file.in_memory() {
                send_parts(to, [head, bytes], idle).await?;
                spare(out);
                return Ok(());
            }
            if !head.is_empty() {
                send(to, Buf::from_vec(head.to_vec()), idle).await?;
            }
            return forward_length(&source, to, buf, file.left(), idle, tap).await;
        }
        // Body bytes that are already here go out with the head: one write for small responses.
        // Those that have to wait for their turn do not keep the head waiting.
        let mut left = kind;
        let mut in_place = false;
        if let BodyKind::Length(n) = kind
            && coding.is_none()
            && !idle.is_limited()
        {
            let b = buf.as_mut().expect("buffer");
            let take = (b.len() as u64).min(n) as usize;
            if let Some(t) = &mut tap {
                t(&b.as_slice()[..take]);
            }
            left = BodyKind::Length(n - take as u64);
            // Where the head of the server was there is mostly room for ours.
            in_place = take == b.len() && b.prepend(&out);
            if !in_place {
                out.extend_from_slice(&b.as_slice()[..take]);
                b.advance(take);
            }
        }
        let first = if in_place {
            spare(out);
            buf.take().expect("buffer")
        } else {
            Buf::from_vec(out)
        };
        // Nothing more is to be known of it, unless the connection ends. (What goes on through a pipe would
        // have to wait for it.)
        let goes_on = matches!(left, BodyKind::Length(n) if n >= WORTH_A_PIPE);
        let mut empty = match if self.last || goes_on { Err(first) } else { to.post(first) } {
            Ok(()) if left == BodyKind::Length(0) => Buf::from_vec(Vec::new()),
            Ok(()) => rt::buf_pool().get(),
            Err(first) => send(to, first, idle.at_once()).await?,
        };
        if buf.is_none() {
            empty.clear();
            *buf = Some(empty);
        }
        let from = &source;
        match (left, coding) {
            (kind, Some(c)) => forward_encoded(from, to, buf, kind, limits, c, idle, tap).await,
            (BodyKind::None | BodyKind::Length(0), None) => Ok(()),
            (BodyKind::Length(n), None) => forward_length(from, to, buf, n, idle, tap).await,
            (BodyKind::Chunked, None) => forward_chunked(from, to, buf, &BodyLimits { framing: limits, max: None, idle, trailers }, tap).await,
            (BodyKind::UntilClose, None) => forward_until_close(from, to, buf, idle, tap).await,
        }
    }

    async fn tunnel(&mut self, server: &ServerConn, early: &[u8], patience: Patience, pace: &Pace, count: &dyn Fn(Way, u64)) {
        let mut out = std::mem::take(&mut self.head);
        out.extend_from_slice(early);
        let first = out.len() as u64;
        if send_bytes(self.io, out, patience.client).await.is_err() {
            return;
        }
        count(Way::Down, first);
        // Nothing of the client is waiting: `check` refuses an upgrade that is followed by more.
        pipe_at(self.io, server, patience, pace, count).await;
    }

    async fn answer(&mut self, mut response: Vec<u8>, head_only: bool, pace: &Pace) -> Result<(), Gone> {
        if head_only {
            response.truncate(reply::head_len(&response));
        } else if pace.limits(Way::Down) {
            let body = response.split_off(reply::head_len(&response));
            send_bytes(self.io, response, self.write_timeout).await.map_err(|_| Gone)?;
            let slowly = Idle::from(self.write_timeout).at(pace, Way::Down);
            return send(self.io, Buf::from_vec(body), slowly).await.map(drop).map_err(|_| Gone);
        }
        send_bytes(self.io, response, self.write_timeout).await.map_err(|_| Gone)
    }
}
