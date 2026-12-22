//! HTTP/2 towards clients (TLS with ALPN `h2`, or cleartext h2c with prior knowledge),
//! proxied to HTTP/1.1 servers.
//!
//! One connection = a reader (feeds bytes into the sans-IO [`Connection`] and dispatches
//! events), a flusher (writes `pending_output`), and one task per stream. They share the
//! connection through a `RefCell` that is never held across an `.await`.
//!
//! Every request goes through the same [`decide`] as HTTP/1: the HTTP/2 fields are turned
//! into an HTTP/1 `Request` first, so limits, routing, redirects, rate limits and the SNI
//! check are one code path for both protocols.
//!
//! Memory: request body chunks wait in a per-connection queue until the stream task
//! forwards them; past `MAX_BUFFERED` the reader stops reading from the client (HTTP/2
//! flow control then stops the client), so a slow server cannot make us buffer unbounded.

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, VecDeque};
use std::future::{Future, poll_fn};
use std::net::SocketAddr;
use std::rc::Rc;
use std::task::{Poll, Waker};
use std::time::Duration;

use uniproxy_buf::Buf;
use uniproxy_h1::{BodyKind, ChunkedDecoder, Header, Method, Request, Status, Version, parse_response, response_body};
use uniproxy_h2srv::{Connection, Event, ServerSettings};
use uniproxy_rt::{self as rt, AsyncStream, JoinHandle};

use crate::conn::{Exchange, MethodKind, Plan, Step, acquire, decide, record_stats};
use crate::io::{HeadError, read_head};
use crate::service::{RouteRt, Worker};

/// Request body bytes buffered per connection before the reader pauses.
const MAX_BUFFERED: usize = 1024 * 1024;

/// A single-waiter wake-up flag.
#[derive(Default)]
struct Notify {
    set: Cell<bool>,
    waker: RefCell<Option<Waker>>,
}

impl Notify {
    fn notify(&self) {
        self.set.set(true);
        if let Some(w) = self.waker.borrow_mut().take() {
            w.wake();
        }
    }

    async fn wait(&self) {
        poll_fn(|cx| {
            if self.set.replace(false) {
                return Poll::Ready(());
            }
            *self.waker.borrow_mut() = Some(cx.waker().clone());
            Poll::Pending
        })
        .await
    }
}

#[derive(Default)]
struct StreamIn {
    body: VecDeque<Vec<u8>>,
    ended: bool,
    reset: bool,
    data: Rc<Notify>,
    writable: Rc<Notify>,
    task: Option<JoinHandle>,
}

struct Shared {
    conn: RefCell<Connection>,
    streams: RefCell<HashMap<u32, StreamIn>>,
    /// Output is pending.
    out: Notify,
    /// A stream task took body bytes (the reader may resume).
    drained: Notify,
    buffered: Cell<usize>,
    closed: Cell<bool>,
    /// Asks the reader to stop (idle timeout, timer failure).
    stop: Notify,
    /// The flusher wrote some output (the reader may feed held-back input again).
    flushed: Notify,
    /// Loop time of the last bytes from the client.
    last_read: Cell<std::time::Instant>,
}

impl Shared {
    fn flush_soon(&self) {
        self.out.notify();
    }
}

fn now_ms(w: &Worker) -> u64 {
    rt::now().saturating_duration_since(w.svc.epoch).as_millis() as u64
}

/// Serves one HTTP/2 connection. `first` holds bytes already read (h2c preface).
pub(crate) async fn serve_h2<C: AsyncStream + 'static>(
    client: C,
    first: Buf,
    peer: SocketAddr,
    local: Option<SocketAddr>,
    tls: Option<Option<String>>,
    proto: crate::conn::Proto,
    w: Rc<Worker>,
) {
    let sh = Rc::new(Shared {
        conn: RefCell::new(Connection::new(ServerSettings::default())),
        streams: RefCell::new(HashMap::new()),
        out: Notify::default(),
        drained: Notify::default(),
        buffered: Cell::new(0),
        closed: Cell::new(false),
        stop: Notify::default(),
        flushed: Notify::default(),
        last_read: Cell::new(rt::now()),
    });
    let client = Rc::new(client);
    let flusher = rt::spawn(flush_loop(client.clone(), sh.clone()));
    let ticker = rt::spawn(tick_loop(sh.clone(), w.clone()));
    sh.flush_soon(); // our SETTINGS

    let mut buf = Some(first);
    loop {
        // Feed everything buffered; the connection may stop early under backpressure.
        let res = {
            let b = buf.as_ref().expect("buffer");
            sh.conn.borrow_mut().feed(b.as_slice(), now_ms(&w))
        };
        let consumed = match res {
            Ok(n) => {
                buf.as_mut().expect("buffer").advance(n);
                n
            }
            Err(_) => break, // GOAWAY queued; flushed below
        };
        let events = dispatch(&sh, &w, peer, local, &tls, &proto);
        sh.flush_soon();
        if sh.conn.borrow().is_closed() {
            break;
        }
        while sh.buffered.get() > MAX_BUFFERED {
            sh.drained.wait().await;
        }
        let leftover = !buf.as_ref().expect("buffer").is_empty();
        if leftover && (consumed > 0 || events > 0) {
            continue; // more complete frames may follow (or the event queue had filled up)
        }
        if leftover && !sh.conn.borrow().pending_output().is_empty() {
            // `feed` held input back because our output is not written yet: wait for the
            // flusher, not for the client (which is waiting for us).
            sh.flushed.wait().await;
            continue;
        }
        let mut b = buf.take().expect("buffer");
        b.compact();
        if b.spare_mut().is_empty() {
            let cap = b.capacity();
            b = crate::io::grow(b, 2 * cap);
        }
        // Only a stop request interrupts the read: a timeout here would drop the buffer
        // and with it any partial frame (timers live in `tick_loop`).
        let mut recv = std::pin::pin!(client.recv(b));
        let mut stop = std::pin::pin!(sh.stop.wait());
        let got = poll_fn(|cx| {
            if stop.as_mut().poll(cx).is_ready() {
                return Poll::Ready(None);
            }
            recv.as_mut().poll(cx).map(Some)
        })
        .await;
        match got {
            None => break,
            Some((Ok(0) | Err(_), _)) => break,
            Some((Ok(_), b)) => {
                sh.last_read.set(rt::now());
                buf = Some(b);
            }
        }
    }
    // Wind down: stop stream tasks, flush what is queued (GOAWAY), close.
    for (_, st) in sh.streams.borrow_mut().drain() {
        if let Some(t) = st.task {
            t.abort();
        }
    }
    sh.closed.set(true);
    sh.flush_soon();
    let _ = rt::timeout(Duration::from_secs(1), poll_fn(|cx| {
        if sh.conn.borrow().pending_output().is_empty() {
            Poll::Ready(())
        } else {
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }))
    .await;
    flusher.abort();
    ticker.abort();
    let _ = client.shutdown_write().await;
}

/// Connection timers: SETTINGS ACK timeout (inside `Connection::tick`) and the keep-alive
/// idle timeout when no stream is open.
async fn tick_loop(sh: Rc<Shared>, w: Rc<Worker>) {
    loop {
        rt::sleep(Duration::from_millis(500)).await;
        if sh.closed.get() {
            return;
        }
        if rt::shutdown_requested() {
            // Graceful shutdown: GOAWAY (in-flight streams finish), then close when idle.
            sh.conn.borrow_mut().go_away(uniproxy_h2srv::ErrorCode::NO_ERROR);
            sh.flush_soon();
            if sh.conn.borrow().open_streams() == 0 {
                sh.stop.notify();
                return;
            }
        }
        let failed = sh.conn.borrow_mut().tick(now_ms(&w)).is_err();
        let idle_for = rt::now().saturating_duration_since(sh.last_read.get());
        let idle = sh.conn.borrow().open_streams() == 0 && idle_for >= w.svc.opts.keepalive_timeout;
        if idle {
            sh.conn.borrow_mut().go_away(uniproxy_h2srv::ErrorCode::NO_ERROR);
        }
        if failed || idle {
            sh.flush_soon();
            sh.stop.notify();
            return;
        }
    }
}

async fn flush_loop<C: AsyncStream>(client: Rc<C>, sh: Rc<Shared>) {
    loop {
        let chunk = {
            let c = sh.conn.borrow();
            let out = c.pending_output();
            if out.is_empty() {
                None
            } else {
                let n = out.len().min(64 * 1024);
                Some(out[..n].to_vec())
            }
        };
        match chunk {
            None => {
                if sh.closed.get() {
                    return;
                }
                sh.out.wait().await;
            }
            Some(bytes) => {
                let n = bytes.len();
                if client.send_all(Buf::from_vec(bytes)).await.0.is_err() {
                    sh.closed.set(true);
                    return;
                }
                sh.conn.borrow_mut().consume_output(n);
                sh.flushed.notify();
            }
        }
    }
}

/// Handles every queued event; returns how many there were.
fn dispatch(
    sh: &Rc<Shared>,
    w: &Rc<Worker>,
    peer: SocketAddr,
    local: Option<SocketAddr>,
    tls: &Option<Option<String>>,
    proto: &crate::conn::Proto,
) -> usize {
    let mut count = 0;
    loop {
        let ev = sh.conn.borrow_mut().poll_event();
        let Some(ev) = ev else { return count };
        count += 1;
        match ev {
            Event::Request { stream, headers, end_stream } => start_stream(sh, w, peer, local, tls, proto, stream, headers, end_stream),
            Event::Data { stream, data, end_stream } => {
                let mut streams = sh.streams.borrow_mut();
                if let Some(st) = streams.get_mut(&stream) {
                    if !data.is_empty() {
                        sh.buffered.set(sh.buffered.get() + data.len());
                        st.body.push_back(data);
                    }
                    st.ended |= end_stream;
                    st.data.notify();
                }
            }
            Event::Trailers { stream, .. } => {
                // Request trailers are not forwarded to HTTP/1 servers (rarely used; gRPC
                // needs HTTP/2 to the server, which comes later).
                if let Some(st) = sh.streams.borrow_mut().get_mut(&stream) {
                    st.ended = true;
                    st.data.notify();
                }
            }
            Event::Reset { stream, .. } => {
                if let Some(mut st) = sh.streams.borrow_mut().remove(&stream) {
                    st.reset = true;
                    let freed: usize = st.body.iter().map(Vec::len).sum();
                    sh.buffered.set(sh.buffered.get().saturating_sub(freed));
                    sh.drained.notify();
                    if let Some(t) = st.task.take() {
                        t.abort();
                    }
                }
            }
            Event::Writable { stream } => {
                if let Some(st) = sh.streams.borrow().get(&stream) {
                    st.writable.notify();
                }
            }
            Event::GoAway { .. } => {}
        }
    }
}

/// HTTP/2 fields → an HTTP/1 request head, so `decide` sees one request shape.
struct H1View {
    method: Vec<u8>,
    target: Vec<u8>,
    /// Owned name/value pairs; `host` first (from `:authority`), cookies joined (RFC 9113 8.2.3).
    fields: Vec<(Vec<u8>, Vec<u8>)>,
}

fn to_h1(headers: Vec<(Vec<u8>, Vec<u8>)>) -> Option<H1View> {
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
                if authority.is_none() {
                    authority = Some(v);
                }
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
    Some(H1View { method: method?, target: path.unwrap_or_else(|| b"*".to_vec()), fields })
}

fn method_of(m: &[u8]) -> Method<'_> {
    match m {
        b"GET" => Method::Get,
        b"HEAD" => Method::Head,
        b"POST" => Method::Post,
        b"PUT" => Method::Put,
        b"DELETE" => Method::Delete,
        b"CONNECT" => Method::Connect,
        b"OPTIONS" => Method::Options,
        b"TRACE" => Method::Trace,
        b"PATCH" => Method::Patch,
        other => Method::Other(other),
    }
}

#[allow(clippy::too_many_arguments)]
fn start_stream(
    sh: &Rc<Shared>,
    w: &Rc<Worker>,
    peer: SocketAddr,
    local: Option<SocketAddr>,
    tls: &Option<Option<String>>,
    proto: &crate::conn::Proto,
    stream: u32,
    headers: Vec<(Vec<u8>, Vec<u8>)>,
    end_stream: bool,
) {
    let started = rt::now();
    let Some(view) = to_h1(headers) else {
        let _ = sh.conn.borrow_mut().send_reset(stream, uniproxy_h2srv::ErrorCode::PROTOCOL_ERROR);
        return;
    };
    let fe = if tls.is_some() { w.svc.ids.https } else { w.svc.ids.http };
    let step = decide_view(w, &view, end_stream, peer, local, tls, proto, &[]);
    match step {
        Step::Respond { bytes, .. } => respond_now(sh, w, stream, &bytes, fe, started),
        Step::Tarpit { bytes, delay, .. } => {
            let (sh2, w2) = (sh.clone(), w.clone());
            rt::spawn(async move {
                rt::sleep(delay).await;
                respond_now(&sh2, &w2, stream, &bytes, fe, started);
            });
        }
        Step::Proxy(plan) => {
            let (data, writable) = register(sh, stream, end_stream);
            let (sh2, w2) = (sh.clone(), w.clone());
            let task = rt::spawn(async move {
                run_proxy(&sh2, &w2, stream, plan, peer, &data, &writable, fe, started).await;
            });
            if let Some(st) = sh.streams.borrow_mut().get_mut(&stream) {
                st.task = Some(task);
            }
        }
        Step::Verify { list, header } => {
            // A userlist check needs a password hash: run it off the event loop, then decide
            // again. The stream is registered now so its DATA frames are kept meanwhile.
            let (data, writable) = register(sh, stream, end_stream);
            let (sh2, w2, tls, base) = (sh.clone(), w.clone(), tls.clone(), proto.clone());
            let task = rt::spawn(async move {
                let mut known: Vec<(String, Option<String>)> = Vec::new();
                let mut next = Some((list, header));
                let step = loop {
                    let Some((list, header)) = next.take() else { unreachable!() };
                    let user = match w2.svc.userlists.get(&list) {
                        Some(ul) if known.len() < 16 => crate::authpool::verify(ul.clone(), header).await,
                        _ => None,
                    };
                    known.push((list, user));
                    match decide_view(&w2, &view, end_stream, peer, local, &tls, &base, &known) {
                        Step::Verify { list, header } => next = Some((list, header)),
                        other => break other,
                    }
                };
                match step {
                    Step::Proxy(plan) => run_proxy(&sh2, &w2, stream, plan, peer, &data, &writable, fe, started).await,
                    Step::Respond { bytes, .. } => {
                        unregister(&sh2, stream);
                        respond_now(&sh2, &w2, stream, &bytes, fe, started);
                    }
                    Step::Tarpit { bytes, delay, .. } => {
                        unregister(&sh2, stream);
                        rt::sleep(delay).await;
                        respond_now(&sh2, &w2, stream, &bytes, fe, started);
                    }
                    Step::Verify { .. } => unreachable!("loop above"),
                }
            });
            if let Some(st) = sh.streams.borrow_mut().get_mut(&stream) {
                st.task = Some(task);
            }
        }
    }
}

/// The HTTP/1 view of an HTTP/2 request, decided.
#[allow(clippy::too_many_arguments)]
fn decide_view(
    w: &Worker,
    view: &H1View,
    end_stream: bool,
    peer: SocketAddr,
    local: Option<SocketAddr>,
    tls: &Option<Option<String>>,
    base: &crate::conn::Proto,
    known: &[(String, Option<String>)],
) -> Step {
    let hs: Vec<Header<'_>> = view.fields.iter().map(|(n, v)| Header { name: n, value: v }).collect();
    let req = Request { method: method_of(&view.method), target: &view.target, version: Version::Http11, headers: &hs };
    let length = hs
        .iter()
        .find(|h| h.name == b"content-length")
        .and_then(|h| std::str::from_utf8(h.value).ok()?.parse::<u64>().ok());
    let body = match (end_stream, length) {
        (true, _) => BodyKind::None,
        (false, Some(n)) => BodyKind::Length(n),
        (false, None) => BodyKind::Chunked,
    };
    let proto = crate::conn::Proto { alpn: tls.is_some().then_some(b"h2"), h2: true, ..base.clone() };
    decide(w, &req, body, peer, local, tls.as_ref(), proto, known)
}

fn respond_now(sh: &Shared, w: &Worker, stream: u32, bytes: &[u8], fe: uniproxy_stats::FrontendId, started: std::time::Instant) {
    let mut ex = Exchange::new();
    ex.status = respond_from_h1(sh, stream, bytes);
    ex.bytes_out = bytes.len() as u64;
    record_stats(w, fe, None, &ex, started);
    sh.flush_soon();
}

/// Starts keeping the stream's request body (DATA frames) for a proxy task.
fn register(sh: &Shared, stream: u32, end_stream: bool) -> (Rc<Notify>, Rc<Notify>) {
    let st = StreamIn { ended: end_stream, ..StreamIn::default() };
    let (data, writable) = (st.data.clone(), st.writable.clone());
    sh.streams.borrow_mut().insert(stream, st);
    (data, writable)
}

fn unregister(sh: &Shared, stream: u32) {
    if let Some(st) = sh.streams.borrow_mut().remove(&stream) {
        let freed: usize = st.body.iter().map(Vec::len).sum();
        sh.buffered.set(sh.buffered.get().saturating_sub(freed));
    }
    sh.drained.notify();
}

#[allow(clippy::too_many_arguments)]
async fn run_proxy(
    sh: &Shared,
    w: &Worker,
    stream: u32,
    plan: Plan,
    peer: SocketAddr,
    data: &Notify,
    writable: &Notify,
    fe: uniproxy_stats::FrontendId,
    started: std::time::Instant,
) {
    let mut ex = Exchange::new();
    ex.unique_id = plan.unique_id.clone();
    ex.req_captures = plan.req_captures.clone();
    let route = plan.route;
    proxy_stream(sh, w, stream, plan, peer, data, writable, &mut ex).await;
    record_stats(w, fe, Some(route), &ex, started);
    unregister(sh, stream);
    sh.flush_soon();
}

/// Sends a proxy-generated HTTP/1 response (errors, redirects) as HTTP/2. Returns the status.
fn respond_from_h1(sh: &Shared, stream: u32, bytes: &[u8]) -> u16 {
    // As many fields as an error file may carry (see `errors::MAX_ERRORFILE_HEADERS`).
    let mut hs = [Header::default(); 128];
    let Ok(Status::Complete { value: r, head_len }) = parse_response(bytes, &uniproxy_h1::Limits::default(), &mut hs) else {
        let _ = sh.conn.borrow_mut().send_reset(stream, uniproxy_h2srv::ErrorCode::INTERNAL_ERROR);
        return 0;
    };
    let status = r.status.to_string();
    let mut fields: Vec<(&[u8], &[u8])> = vec![(b":status", status.as_bytes())];
    for h in r.headers {
        if !is_h2_forbidden(h.name) {
            fields.push((h.name, h.value));
        }
    }
    let body = &bytes[head_len..];
    let mut c = sh.conn.borrow_mut();
    let lower: Vec<(Vec<u8>, &[u8])> = fields.iter().map(|(n, v)| (n.to_ascii_lowercase(), *v)).collect();
    let refs: Vec<(&[u8], &[u8])> = lower.iter().map(|(n, v)| (n.as_slice(), *v)).collect();
    if c.send_headers(stream, &refs, body.is_empty()).is_ok() && !body.is_empty() {
        // Small fixed bodies always fit the initial window.
        let _ = c.send_data(stream, body, true);
    }
    r.status
}

/// Connection-specific fields are not allowed in HTTP/2 (RFC 9113 8.2.2).
fn is_h2_forbidden(name: &[u8]) -> bool {
    [&b"connection"[..], b"keep-alive", b"proxy-connection", b"transfer-encoding", b"upgrade", b"te"]
        .iter()
        .any(|f| name.eq_ignore_ascii_case(f))
}

/// Next request body chunk for `stream`; `None` at the end (or reset).
async fn next_chunk(sh: &Shared, stream: u32, data: &Notify) -> Option<Vec<u8>> {
    loop {
        {
            let mut streams = sh.streams.borrow_mut();
            let st = streams.get_mut(&stream)?;
            if let Some(c) = st.body.pop_front() {
                sh.buffered.set(sh.buffered.get().saturating_sub(c.len()));
                sh.drained.notify();
                return Some(c);
            }
            if st.ended || st.reset {
                return None;
            }
        }
        data.wait().await;
    }
}

/// Sends response body bytes on `stream`, waiting for flow-control credit as needed.
async fn send_body(sh: &Shared, stream: u32, mut data: &[u8], end: bool, writable: &Notify) -> bool {
    loop {
        let r = sh.conn.borrow_mut().send_data(stream, data, end);
        sh.flush_soon();
        match r {
            Ok(n) if n == data.len() => return true,
            Ok(n) => {
                data = &data[n..];
                writable.wait().await;
            }
            Err(_) => return false,
        }
    }
}

/// `send_body` through the response's encoder, when it is compressed.
#[allow(clippy::too_many_arguments)]
async fn send_coded(
    sh: &Shared,
    stream: u32,
    data: &[u8],
    end: bool,
    writable: &Notify,
    coding: &mut Option<crate::conn::Coding>,
    flush: bool,
    writer: &mut Option<uniproxy_cache::Writer>,
) -> bool {
    let Some(c) = coding else {
        if let Some(wr) = writer.as_mut() {
            wr.body(data);
        }
        return send_body(sh, stream, data, end, writable).await;
    };
    let mut out = Vec::new();
    let r = if end {
        c.encoder.encode(data, &mut out).and_then(|()| c.encoder.finish(&mut out))
    } else if flush {
        c.encoder.encode(data, &mut out).and_then(|()| c.encoder.flush(&mut out))
    } else {
        c.encoder.encode(data, &mut out)
    };
    if r.is_err() {
        return false;
    }
    if let Some(wr) = writer.as_mut() {
        wr.body(&out);
    }
    if out.is_empty() && !end {
        return true;
    }
    send_body(sh, stream, &out, end, writable).await
}

#[allow(clippy::too_many_arguments)]
async fn proxy_stream(
    sh: &Shared,
    w: &Worker,
    stream: u32,
    mut plan: Plan,
    peer: SocketAddr,
    data: &Notify,
    writable: &Notify,
    ex: &mut Exchange,
) {
    let RouteRt::Proxy { connect, request, idle, queue, retries, redispatch, retry_on, persist, .. } = &w.svc.routes[plan.route]
    else {
        return;
    };
    let (connect, request, idle, queue, retries, redispatch, persist) =
        (*connect, *request, *idle, *queue, *retries, *redispatch, *persist);
    let conn_failure = retry_on.conn_failure;
    let picker = w.pickers[plan.route].as_ref().expect("picker");
    let bodiless = plan.body == BodyKind::None;
    let pages = crate::conn::Pages { w, site: plan.cache_site, route: plan.route, snap: plan.snapshot.as_deref() };
    let reply = |ex: &mut Exchange, status: u16| {
        ex.status = status;
        let bytes = pages.render(status, &[], false);
        respond_from_h1(sh, stream, &bytes);
        sh.flush_soon();
    };

    let stick = plan.persist.as_ref().map(|p| crate::conn::Stick { id: p.server.as_slice(), forced: persist || plan.force_persist });
    let mut att = crate::conn::Attempts::new(retries, conn_failure, redispatch);
    let Some((server, lease, reused)) =
        acquire(picker, w, peer.ip(), bodiless, connect, queue, plan.hash_key, &mut att, stick, plan.use_server, None, crate::conn::IdlePolicy::default(), ex).await
    else {
        if ex.term != "sQ" {
            ex.term = "SC";
        }
        return reply(ex, 503);
    };
    ex.server = Some(lease.server().addr);
    ex.server_index = Some(lease.index());
    let mut out_head = plan.head;
    if let Some(name) = &plan.send_name {
        crate::head::append_header(&mut out_head, name.as_bytes(), lease.server().addr.to_string().as_bytes());
    }
    if server.send_all(Buf::from_vec(out_head)).await.0.is_err() {
        ex.term = "SH";
        return reply(ex, 502);
    }
    // Request body: as-is for Content-Length, chunk-framed otherwise.
    if !bodiless {
        let chunked = plan.body == BodyKind::Chunked;
        while let Some(c) = next_chunk(sh, stream, data).await {
            let framed = if chunked {
                let mut f = format!("{:x}\r\n", c.len()).into_bytes();
                f.extend_from_slice(&c);
                f.extend_from_slice(b"\r\n");
                f
            } else {
                c
            };
            if server.send_all(Buf::from_vec(framed)).await.0.is_err() {
                ex.term = "SH";
                return reply(ex, 502);
            }
        }
        if chunked && server.send_all(Buf::from_vec(b"0\r\n\r\n".to_vec())).await.0.is_err() {
            ex.term = "SH";
            return reply(ex, 502);
        }
    }
    // Response head (interim 1xx are dropped: HTTP/2 clients don't need 100 Continue here).
    let sent_at = std::time::Instant::now();
    let mut sbuf = Some(rt::buf_pool().get());
    let n = loop {
        match read_head(&server, &mut sbuf, w.svc.opts.max_response_head, request).await {
            Ok(n) => {
                let d = &sbuf.as_ref().expect("buffer").as_slice()[..n];
                if d.starts_with(b"HTTP/1.1 1") || d.starts_with(b"HTTP/1.0 1") {
                    sbuf.as_mut().expect("buffer").advance(n);
                    continue;
                }
                break n;
            }
            Err(HeadError::Timeout { .. }) => {
                ex.term = "sH";
                return reply(ex, 504);
            }
            Err(_) => {
                ex.term = "SH";
                return reply(ex, 502);
            }
        }
    };
    ex.ttfb = Some(sent_at.elapsed());
    let mut hs = [Header::default(); 101];
    let limits = uniproxy_h1::Limits { max_head_bytes: w.svc.opts.max_response_head, ..w.svc.limits };
    let head = sbuf.as_ref().expect("buffer").as_slice()[..n].to_vec();
    let Ok(Status::Complete { value: resp, .. }) = parse_response(&head, &limits, &mut hs) else {
        ex.term = "SH";
        return reply(ex, 502);
    };
    let req_method = if plan.method == MethodKind::Head { Method::Head } else { Method::Get };
    let Ok(rbody) = response_body(&resp, &req_method) else {
        ex.term = "SH";
        return reply(ex, 502);
    };
    sbuf.as_mut().expect("buffer").advance(n);
    ex.status = resp.status;
    ex.resp_captures = crate::site_opts::capture_all(resp.headers, &w.svc.site_ext[plan.cache_site].captures.response);
    let edited = crate::conn::response_rules(w, plan.route, &plan.snapshot, &resp, Some(crate::conn::backend_view(&server, &lease, reused)));
    let ehs;
    let eff = match &edited {
        crate::conn::RespRules::Unchanged => resp,
        crate::conn::RespRules::Reply(r) => {
            // Answer with the rule's reply; the backend connection is dropped, not reused.
            let bytes = pages.finish(crate::conn::reply_bytes(&w.svc.errors, Some(plan.cache_site), r, false), false);
            ex.status = respond_from_h1(sh, stream, &bytes);
            ex.term = "PR";
            ex.bytes_out = bytes.len() as u64;
            sh.flush_soon();
            return;
        }
        crate::conn::RespRules::Edited { status, headers, .. } => {
            ehs = headers.as_ref().map(|l| l.iter().map(|(n, v)| Header { name: n, value: v }).collect::<Vec<_>>());
            let st = status.unwrap_or(resp.status);
            ex.status = st;
            uniproxy_h1::Response { version: resp.version, status: st, reason: b"", headers: ehs.as_deref().unwrap_or(resp.headers) }
        }
    };

    // Response fields: lowercase, no connection-specific fields, response rules applied.
    let route_cfg = w.svc.router.route_config(uniproxy_route::RouteId::from_index(plan.route));
    let site_cfg = w.svc.router.site_config(w.svc.router.site_of(uniproxy_route::RouteId::from_index(plan.route)));
    let rules = [&site_cfg.response_headers, &route_cfg.response_headers];
    let mut coding = crate::conn::compression(w, plan.route, plan.compress.as_deref(), &eff, rbody);
    let chs;
    let eff = match &coding {
        Some(c) => {
            chs = c.headers.iter().map(|(n, v)| Header { name: n, value: v }).collect::<Vec<_>>();
            uniproxy_h1::Response { headers: &chs, ..eff }
        }
        None => eff,
    };
    let flush = matches!(rbody, BodyKind::Chunked | BodyKind::UntilClose);
    let status = eff.status.to_string();
    let mut fields: Vec<(Vec<u8>, Vec<u8>)> = vec![(b":status".to_vec(), status.into_bytes())];
    for h in eff.headers {
        let dropped_by_rule = rules.iter().any(|r| {
            r.remove.iter().any(|x| h.name.eq_ignore_ascii_case(x.as_bytes()))
                || r.set.iter().any(|(x, _)| h.name.eq_ignore_ascii_case(x.as_bytes()))
        });
        if is_h2_forbidden(h.name) || dropped_by_rule {
            continue;
        }
        fields.push((h.name.to_ascii_lowercase(), h.value.to_vec()));
    }
    for (i, r) in rules.iter().enumerate() {
        for (n, v) in &r.set {
            let later = rules[i + 1..].iter().any(|l| l.set.iter().any(|(m, _)| m == n) || l.remove.iter().any(|m| m == n));
            if !later {
                fields.push((n.as_bytes().to_vec(), v.as_bytes().to_vec()));
            }
        }
    }
    let refs: Vec<(&[u8], &[u8])> = fields.iter().map(|(n, v)| (n.as_slice(), v.as_slice())).collect();
    let no_body = matches!(rbody, BodyKind::None | BodyKind::Length(0));
    // Cache: store what the client gets (fields after :status), invalidate after unsafe requests.
    let now = crate::conn::unix_now();
    let mut writer = plan.cache_ticket.take().and_then(|t| {
        t.accept_head(&uniproxy_cache::ResponseView { status: eff.status, headers: &refs[1..] }, now)
    });
    if let Some(key) = plan.cache_inval.take()
        && (200..400).contains(&eff.status)
        && let Some(cache) = w.caches[plan.cache_site].as_ref()
    {
        cache.invalidate(&key.view());
    }
    if sh.conn.borrow_mut().send_headers(stream, &refs, no_body).is_err() {
        return;
    }
    sh.flush_soon();
    if no_body {
        if let Some(wr) = writer {
            wr.finish(now);
        }
        reuse(w, &lease, server, &sbuf, &resp, plan.server_close, pool_cap(w, plan.route));
        return;
    }

    // Response body → DATA frames.
    let mut sent = 0u64;
    let ok = match rbody {
        BodyKind::Length(mut left) => {
            let mut ok = true;
            while left > 0 {
                if sbuf.as_ref().expect("buffer").is_empty() && !fill(&server, &mut sbuf, idle).await {
                    ok = false;
                    break;
                }
                let b = sbuf.as_mut().expect("buffer");
                let take = (b.len() as u64).min(left) as usize;
                left -= take as u64;
                if !send_coded(sh, stream, &b.as_slice()[..take], left == 0, writable, &mut coding, flush, &mut writer).await {
                    ok = false;
                    break;
                }
                sbuf.as_mut().expect("buffer").advance(take);
                sent += take as u64;
            }
            ok
        }
        BodyKind::Chunked => {
            let mut dec = ChunkedDecoder::new(limits);
            let mut ok = true;
            'outer: loop {
                if sbuf.as_ref().expect("buffer").is_empty() && !fill(&server, &mut sbuf, idle).await {
                    ok = false;
                    break;
                }
                loop {
                    let b = sbuf.as_ref().expect("buffer");
                    if b.is_empty() {
                        break;
                    }
                    let Ok(d) = dec.decode(b.as_slice()) else {
                        ok = false;
                        break 'outer;
                    };
                    let piece = d.data.clone().map(|r| b.as_slice()[r].to_vec());
                    sbuf.as_mut().expect("buffer").advance(d.consumed);
                    if let Some(p) = piece
                        && !p.is_empty()
                    {
                        sent += p.len() as u64;
                        if !send_coded(sh, stream, &p, false, writable, &mut coding, flush, &mut writer).await {
                            ok = false;
                            break 'outer;
                        }
                    }
                    if d.done {
                        break 'outer;
                    }
                    if d.consumed == 0 {
                        break;
                    }
                }
            }
            ok && send_coded(sh, stream, &[], true, writable, &mut coding, flush, &mut writer).await
        }
        BodyKind::UntilClose => loop {
            if sbuf.as_ref().expect("buffer").is_empty() && !fill(&server, &mut sbuf, idle).await {
                break send_coded(sh, stream, &[], true, writable, &mut coding, flush, &mut writer).await;
            }
            let b = sbuf.as_mut().expect("buffer");
            let piece = b.as_slice().to_vec();
            b.clear();
            sent += piece.len() as u64;
            if !send_coded(sh, stream, &piece, false, writable, &mut coding, flush, &mut writer).await {
                break false;
            }
        },
        BodyKind::None => true,
    };
    ex.bytes_out = sent;
    if !plan.trackers.is_empty() {
        crate::stick::on_response(&plan.trackers, ex.status, sent, now_ms(w));
    }
    if !ok {
        ex.term = "SD";
        let _ = sh.conn.borrow_mut().send_reset(stream, uniproxy_h2srv::ErrorCode::INTERNAL_ERROR);
        sh.flush_soon();
        return;
    }
    if let Some(wr) = writer {
        wr.finish(crate::conn::unix_now());
    }
    if rbody != BodyKind::UntilClose {
        reuse(w, &lease, server, &sbuf, &resp, plan.server_close, pool_cap(w, plan.route));
    }
}

/// The route's `pool_max_conn` as an idle-connection cap (`None`: this thread's default).
fn pool_cap(w: &Worker, route: usize) -> Option<usize> {
    match &w.svc.routes[route] {
        RouteRt::Proxy { pool_max_conn, .. } => pool_max_conn.map(|n| n as usize),
        _ => None,
    }
}

fn reuse(
    w: &Worker,
    lease: &uniproxy_core::lb::Lease,
    server: uniproxy_core::upstream::Upstream,
    sbuf: &Option<Buf>,
    resp: &uniproxy_h1::Response<'_, '_>,
    server_close: bool,
    cap: Option<usize>,
) {
    let close = uniproxy_h1::connection_tokens(resp.headers).close || resp.version == Version::Http10;
    if !close && !server_close && sbuf.as_ref().is_some_and(|b| b.is_empty()) {
        w.idle.put(lease.server().addr, server, rt::now(), cap);
    }
}

/// Reads more server bytes into `sbuf` within `idle`. False on EOF, error or timeout.
async fn fill(server: &uniproxy_core::upstream::Upstream, sbuf: &mut Option<Buf>, idle: Duration) -> bool {
    let mut b = sbuf.take().expect("buffer");
    b.compact();
    match rt::timeout(idle, server.recv(b)).await {
        Ok((Ok(n), b)) => {
            *sbuf = Some(b);
            n > 0
        }
        Ok((Err(_), b)) => {
            *sbuf = Some(b);
            false
        }
        Err(_) => {
            *sbuf = Some(rt::buf_pool().get());
            false
        }
    }
}

/// True when `b` starts with the HTTP/2 connection preface (h2c prior knowledge).
pub(crate) fn is_h2_preface(b: &[u8]) -> bool {
    const P: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    b.len() >= 16 && P.starts_with(&b[..b.len().min(P.len())])
}
