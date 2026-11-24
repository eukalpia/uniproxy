//! One client connection: requests in a keep-alive loop, each routed and proxied.

use std::net::SocketAddr;
use std::rc::Rc;
use std::time::Duration;

use uniproxy_buf::Buf;
use uniproxy_core::lb::{Lease, Picker};
use uniproxy_core::pipe::pipe;
use uniproxy_h1::{
    BodyKind, Header, Method, Status, Version, connection_tokens, expects_continue, parse_request,
    parse_response, request_body, response_body,
};
use uniproxy_route::{HeaderLookup, RequestView, is_suspicious_path};
use uniproxy_rt::{self as rt, AsyncStream, LocalAccept, TcpStream};

use crate::head::{self, Outgoing, own_response, split_target};
use crate::io::{BodyError, HeadError, forward_chunked, forward_length, forward_until_close, read_head, send_bytes};
use crate::service::{RouteRt, Worker};

/// Accept loop for one plain-HTTP listener on the current thread.
pub async fn serve_http(accept: LocalAccept, worker: Rc<Worker>) {
    loop {
        let Ok((client, peer)) = accept.accept().await else { return };
        let w = worker.clone();
        rt::spawn(async move { handle(client, peer, None, &w).await });
    }
}

/// Accept loop for one HTTPS listener: TLS handshake (bounded by the head timeout),
/// then the same request loop as plain HTTP, with `X-Forwarded-Proto: https` and the
/// SNI/Host consistency check.
pub async fn serve_https(accept: LocalAccept, worker: Rc<Worker>, tls: std::sync::Arc<rustls::ServerConfig>) {
    loop {
        let Ok((tcp, peer)) = accept.accept().await else { return };
        let (w, tls) = (worker.clone(), tls.clone());
        rt::spawn(async move {
            let limit = w.svc.opts.head_timeout;
            let Ok(client) = uniproxy_tls::TlsStream::accept(tcp, tls, limit).await else { return };
            let sni = client.sni().map(str::to_owned);
            handle(client, peer, Some(sni), &w).await;
        });
    }
}

/// Request facts kept after the parsed head (which borrows the buffer) is gone.
struct Plan {
    route: usize,
    head: Vec<u8>,
    body: BodyKind,
    method: MethodKind,
    client_close: bool,
    expect_continue: bool,
    upgrade: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MethodKind {
    Head,
    Connect,
    Other,
}

enum Step {
    /// Answer from the proxy itself; `close` ends the connection afterwards.
    Respond { bytes: Vec<u8>, close: bool },
    Proxy(Plan),
}

struct Headers<'a, 'b>(&'a [Header<'b>]);

impl HeaderLookup for Headers<'_, '_> {
    fn get(&self, name: &[u8]) -> Option<&[u8]> {
        self.0.iter().find(|h| h.name.eq_ignore_ascii_case(name)).map(|h| h.value)
    }
}

fn error(status: u16) -> Step {
    Step::Respond { bytes: own_response(status, &[], true), close: true }
}

/// Parses and routes one request head. Synchronous: everything borrowed from the
/// buffer is turned into owned bytes before any `.await`.
/// `tls`: `None` for plain HTTP, `Some(sni)` for HTTPS (SNI may be absent).
fn prepare(w: &Worker, data: &[u8], peer: SocketAddr, tls: Option<&Option<String>>) -> Step {
    let svc = &w.svc;
    let mut hs = [Header::default(); 101];
    let req = match parse_request(data, &svc.limits, &mut hs) {
        Ok(Status::Complete { value, .. }) => value,
        Ok(Status::Partial) => return error(400),
        Err(e) => return error(e.status_code()),
    };
    let body = match request_body(&req) {
        Ok(b) => b,
        Err(e) => return error(e.status_code()),
    };
    if let (BodyKind::Length(n), Some(max)) = (body, svc.opts.max_body)
        && n > max
    {
        return error(413);
    }
    let (authority, origin) = split_target(req.target);
    let host = authority
        .or_else(|| req.headers.iter().find(|h| h.name.eq_ignore_ascii_case(b"host")).map(|h| h.value))
        .unwrap_or(b"");
    let (path, query) = match origin.iter().position(|&b| b == b'?') {
        Some(i) => (&origin[..i], &origin[i + 1..]),
        None => (origin, &b""[..]),
    };
    if is_suspicious_path(path) {
        return error(400);
    }
    let Some(site) = svc.router.site(host) else { return error(404) };
    // Domain fronting: the certificate was chosen for the SNI name; the request must be
    // for the same site (RFC 9110 7.4 allows 421 Misdirected Request here).
    if let Some(Some(sni)) = tls
        && svc.router.site(sni.as_bytes()) != Some(site)
    {
        return error(421);
    }
    let method_bytes: &[u8] = match req.method {
        Method::Get => b"GET",
        Method::Head => b"HEAD",
        Method::Post => b"POST",
        Method::Put => b"PUT",
        Method::Delete => b"DELETE",
        Method::Connect => b"CONNECT",
        Method::Options => b"OPTIONS",
        Method::Trace => b"TRACE",
        Method::Patch => b"PATCH",
        Method::Other(t) => t,
    };
    let view = RequestView { method: method_bytes, path, query, headers: &Headers(req.headers) };
    let Some(route) = svc.router.route(site, &view) else { return error(404) };
    let flags = connection_tokens(req.headers);
    let client_close = flags.close || req.version == Version::Http10;
    match &svc.routes[route.index()] {
        RouteRt::Redirect { to, code } => Step::Respond {
            bytes: own_response(*code, &[("location", to)], client_close),
            close: client_close,
        },
        RouteRt::Proxy { .. } => {
            if req.method == Method::Connect {
                return error(501); // forward proxying is not a reverse proxy's job
            }
            let upgrade = flags.upgrade && req.headers.iter().any(|h| h.name.eq_ignore_ascii_case(b"upgrade"));
            let rules = svc.router.route_config(route);
            let mut head = Vec::with_capacity(data.len() + 128);
            head::request_head(
                &req,
                &Outgoing {
                    client_ip: peer.ip(),
                    tls: tls.is_some(),
                    host,
                    body,
                    upgrade,
                    set: &rules.headers.set,
                    remove: &rules.headers.remove,
                },
                &mut head,
            );
            Step::Proxy(Plan {
                route: route.index(),
                head,
                body,
                method: match req.method {
                    Method::Head => MethodKind::Head,
                    Method::Connect => MethodKind::Connect,
                    _ => MethodKind::Other,
                },
                client_close,
                expect_continue: expects_continue(req.headers),
                upgrade,
            })
        }
    }
}

async fn handle<C: AsyncStream>(client: C, peer: SocketAddr, tls: Option<Option<String>>, w: &Worker) {
    let opts = &w.svc.opts;
    let mut inbuf = Some(head_buf(opts.max_head));
    let mut first = true;
    loop {
        let limit = if first { opts.head_timeout } else { opts.keepalive_timeout };
        let head_len = match read_head(&client, &mut inbuf, opts.max_head, limit).await {
            Ok(n) => n,
            Err(HeadError::Closed | HeadError::Truncated | HeadError::Io(_)) => return,
            Err(HeadError::Timeout { started: false }) if !first => return,
            Err(HeadError::Timeout { .. }) => {
                let _ = send_bytes(&client, own_response(408, &[], true)).await;
                return;
            }
            Err(HeadError::TooLarge) => {
                let _ = send_bytes(&client, own_response(431, &[], true)).await;
                return;
            }
        };
        first = false;
        let step = prepare(w, &inbuf.as_ref().expect("buffer").as_slice()[..head_len], peer, tls.as_ref());
        inbuf.as_mut().expect("buffer").advance(head_len);
        match step {
            Step::Respond { bytes, close } => {
                if send_bytes(&client, bytes).await.is_err() || close {
                    return;
                }
            }
            Step::Proxy(plan) => {
                if !proxy(&client, &mut inbuf, plan, peer, w).await {
                    return;
                }
            }
        }
    }
}

/// A head buffer of at least `max` capacity, from the pool when it fits.
fn head_buf(max: usize) -> Buf {
    let b = rt::buf_pool().get();
    if b.capacity() >= max {
        return b;
    }
    let mut b = Buf::from_vec(vec![0u8; max]);
    b.clear();
    b
}

/// A server connection for this request: an idle one when the request has no body
/// (it can be replayed if the idle connection turns out dead), else a fresh one.
async fn acquire(
    picker: &Picker,
    w: &Worker,
    client_ip: std::net::IpAddr,
    allow_idle: bool,
    connect: Duration,
    retries: u32,
) -> Option<(TcpStream, Lease, bool)> {
    let mut avoid = Vec::new();
    for _ in 0..=retries {
        let lease = picker.pick(client_ip, &avoid)?;
        let addr = lease.server().addr;
        if allow_idle && let Some(c) = w.idle.take(addr, rt::now()) {
            return Some((c, lease, true));
        }
        match rt::timeout(connect, TcpStream::connect(addr)).await {
            Ok(Ok(c)) => return Some((c, lease, false)),
            _ => avoid.push(lease.index()),
        }
    }
    None
}

/// Proxies one request. Returns whether the client connection stays open.
async fn proxy<C: AsyncStream>(client: &C, inbuf: &mut Option<Buf>, mut plan: Plan, peer: SocketAddr, w: &Worker) -> bool {
    let RouteRt::Proxy { connect, request, idle, .. } = &w.svc.routes[plan.route] else { unreachable!() };
    let (connect, request, idle) = (*connect, *request, *idle);
    let picker = w.pickers[plan.route].as_ref().expect("picker for proxy route");
    let bodiless = matches!(plan.body, BodyKind::None);

    // Small request bodies already in the buffer go out with the head in one write.
    let mut sent_body = 0u64;
    if let BodyKind::Length(n) = plan.body {
        let b = inbuf.as_mut().expect("buffer");
        let take = (b.len() as u64).min(n) as usize;
        if take <= 16 * 1024 {
            plan.head.extend_from_slice(&b.as_slice()[..take]);
            b.advance(take);
            sent_body = take as u64;
        }
    }

    // A reused idle connection may have been closed by the server in the meantime. For
    // replayable (bodiless) requests, one more try on a fresh connection is safe.
    let mut allow_idle = bodiless;
    let (server, lease, mut sbuf, resp_head_len) = loop {
        let Some((server, lease, reused)) = acquire(picker, w, peer.ip(), allow_idle, connect, 3).await else {
            let _ = send_bytes(client, own_response(503, &[], true)).await;
            return false;
        };
        if server.send_all(Buf::from_vec(plan.head.clone())).await.0.is_err() {
            if reused {
                allow_idle = false;
                continue;
            }
            let _ = send_bytes(client, own_response(502, &[], true)).await;
            return false;
        }

        let mut sbuf = Some(rt::buf_pool().get());
        let mut early_final = None;
        if plan.expect_continue && !bodiless {
            // Wait for 100 Continue (or a final answer) before reading the body.
            match read_head(&server, &mut sbuf, w.svc.opts.max_response_head, request).await {
                Ok(n) => {
                    let s = sbuf.as_ref().expect("buffer").as_slice()[..n].to_vec();
                    if is_status(&s, 100) {
                        if send_bytes(client, s).await.is_err() {
                            return false;
                        }
                        sbuf.as_mut().expect("buffer").advance(n);
                    } else {
                        early_final = Some(n);
                    }
                }
                Err(e) => return fail_head(client, e).await,
            }
        }
        if let Some(n) = early_final {
            // The server answered without wanting the body: relay, then close the client
            // since its unread body would be taken for the next request.
            plan.client_close = true;
            break (server, lease, sbuf, n);
        }

        // Request body.
        let body = match plan.body {
            BodyKind::Length(n) => forward_length(client, &server, inbuf, n - sent_body, idle).await.map(drop),
            BodyKind::Chunked => {
                forward_chunked(client, &server, inbuf, &w.svc.limits, w.svc.opts.max_body, idle).await.map(drop)
            }
            BodyKind::None | BodyKind::UntilClose => Ok(()),
        };
        if let Err(e) = body {
            let status = match e {
                BodyError::Framing(_) => 400,
                BodyError::TooLarge => 413,
                BodyError::Timeout => 408,
                BodyError::Source => return false,
                BodyError::Sink => 502,
            };
            let _ = send_bytes(client, own_response(status, &[], true)).await;
            return false;
        }

        // Response head, skipping interim 1xx (relayed) except 101.
        let mut n = loop {
            match read_head(&server, &mut sbuf, w.svc.opts.max_response_head, request).await {
                Ok(n) => {
                    let data = &sbuf.as_ref().expect("buffer").as_slice()[..n];
                    if data.starts_with(b"HTTP/1.1 1") && !is_status(data, 101) {
                        let interim = data.to_vec();
                        sbuf.as_mut().expect("buffer").advance(n);
                        if send_bytes(client, interim).await.is_err() {
                            return false;
                        }
                        continue;
                    }
                    break Some(n);
                }
                Err(HeadError::Closed) if reused && bodiless => break None,
                Err(e) => return fail_head(client, e).await,
            }
        };
        match n.take() {
            Some(n) => break (server, lease, sbuf, n),
            None => {
                allow_idle = false; // stale idle connection: replay on a fresh one
                continue;
            }
        }
    };

    // Parse and rewrite the response head.
    let data = sbuf.as_ref().expect("buffer").as_slice();
    let mut hs = [Header::default(); 101];
    let limits = uniproxy_h1::Limits { max_head_bytes: w.svc.opts.max_response_head, ..w.svc.limits };
    let resp = match parse_response(&data[..resp_head_len], &limits, &mut hs) {
        Ok(Status::Complete { value, .. }) => value,
        _ => {
            let _ = send_bytes(client, own_response(502, &[], true)).await;
            return false;
        }
    };
    let req_method = match plan.method {
        MethodKind::Head => Method::Head,
        MethodKind::Connect => Method::Connect,
        MethodKind::Other => Method::Get,
    };
    let rbody = match response_body(&resp, &req_method) {
        Ok(b) => b,
        Err(_) => {
            let _ = send_bytes(client, own_response(502, &[], true)).await;
            return false;
        }
    };
    let switching = resp.status == 101;
    if switching && !plan.upgrade {
        let _ = send_bytes(client, own_response(502, &[], true)).await;
        return false;
    }
    let server_close = connection_tokens(resp.headers).close || resp.version == Version::Http10;
    let close_client = plan.client_close || rbody == BodyKind::UntilClose;
    let mut out = Vec::with_capacity(resp_head_len + 64);
    head::response_head(&resp, rbody, close_client, switching, keep_length(&resp, rbody), &mut out);
    sbuf.as_mut().expect("buffer").advance(resp_head_len);

    if switching {
        // WebSocket & co: hand both sockets to the byte pipe.
        let early = sbuf.as_ref().expect("buffer").as_slice().to_vec();
        out.extend_from_slice(&early);
        if send_bytes(client, out).await.is_err() {
            return false;
        }
        let pending = inbuf.as_ref().expect("buffer").as_slice().to_vec();
        if !pending.is_empty() && send_bytes(&server, pending).await.is_err() {
            return false;
        }
        pipe(client, &server, idle).await;
        drop(lease);
        return false;
    }

    // Body bytes already here go out with the head (one write for small responses).
    let mut remaining = rbody;
    if let BodyKind::Length(n) = rbody {
        let b = sbuf.as_mut().expect("buffer");
        let take = (b.len() as u64).min(n) as usize;
        if take <= 16 * 1024 {
            out.extend_from_slice(&b.as_slice()[..take]);
            b.advance(take);
            remaining = BodyKind::Length(n - take as u64);
        }
    }
    if send_bytes(client, out).await.is_err() {
        return false;
    }
    let body = match remaining {
        BodyKind::None | BodyKind::Length(0) => Ok(0),
        BodyKind::Length(n) => forward_length(&server, client, &mut sbuf, n, idle).await,
        BodyKind::Chunked => forward_chunked(&server, client, &mut sbuf, &limits, None, idle).await,
        BodyKind::UntilClose => forward_until_close(&server, client, &mut sbuf, idle).await,
    };
    if body.is_err() {
        return false; // the response is cut; the client can only see the connection end
    }

    // Reuse the server connection when it ended cleanly with nothing extra pending.
    let clean = !server_close && rbody != BodyKind::UntilClose && sbuf.as_ref().is_some_and(|b| b.is_empty());
    if clean {
        w.idle.put(lease.server().addr, server, rt::now());
    }
    drop(lease);
    !close_client
}

/// Keep the server's `Content-Length` on bodiless responses where it describes the
/// would-be body (HEAD, 304), since clients use it.
fn keep_length(resp: &uniproxy_h1::Response<'_, '_>, body: BodyKind) -> Option<Vec<u8>> {
    if body != BodyKind::None || resp.status == 204 || (100..200).contains(&resp.status) {
        return None;
    }
    resp.headers.iter().find(|h| h.name.eq_ignore_ascii_case(b"content-length")).map(|h| h.value.to_vec())
}

fn is_status(head: &[u8], code: u16) -> bool {
    head.len() >= 12 && head.starts_with(b"HTTP/1.") && head[9..12] == *format!("{code}").as_bytes()
}

async fn fail_head<C: AsyncStream>(client: &C, e: HeadError) -> bool {
    let status = match e {
        HeadError::Timeout { .. } => 504,
        _ => 502,
    };
    let _ = send_bytes(client, own_response(status, &[], true)).await;
    false
}
