//! One client connection: requests in a keep-alive loop, each routed and proxied.

use std::net::SocketAddr;
use std::rc::Rc;
use std::time::Duration;

use uniproxy_buf::Buf;
use uniproxy_core::lb::{Lease, Picker};
use uniproxy_core::upstream::Upstream;
use uniproxy_core::pipe::pipe;
use uniproxy_h1::{
    BodyKind, Header, Method, Status, Version, connection_tokens, expects_continue, parse_request,
    parse_response, request_body, response_body,
};
use uniproxy_route::{HeaderLookup, RequestView, is_suspicious_path};
use uniproxy_rt::{self as rt, AsyncStream, LocalAccept};

use crate::head::{self, Outgoing, own_response, split_target};
use crate::io::{BodyError, HeadError, forward_chunked, forward_length, forward_until_close, read_head, send_bytes};
use crate::service::{RouteRt, Worker};

/// Accept loop for one plain-HTTP listener on the current thread.
pub async fn serve_http(accept: LocalAccept, worker: Rc<Worker>) {
    // Diagnostics: UNIPROXY_DEBUG_ACCEPTS=1 prints this thread's accepted connections.
    let debug = std::env::var_os("UNIPROXY_DEBUG_ACCEPTS").is_some();
    let accepted = Rc::new(std::cell::Cell::new(0u64));
    if debug {
        let a = accepted.clone();
        rt::spawn(async move {
            loop {
                rt::sleep(Duration::from_secs(5)).await;
                eprintln!("uniproxy: debug: thread {:?} accepted {}", std::thread::current().name(), a.get());
            }
        });
    }
    let _alive = rt::AcceptLoop::enter();
    loop {
        // At the limit: stop accepting; new clients wait in the kernel's backlog instead of
        // being refused, and are taken as soon as a slot frees.
        let Some(slot) = Slot::wait(&worker).await else { return };
        let Some(Ok((client, peer))) = accept.accept_until_shutdown().await else { return };
        accepted.set(accepted.get() + 1);
        let w = worker.clone();
        rt::spawn(async move {
            let _slot = slot;
            let local = client.local_addr().ok();
            handle(client, peer, local, None, Proto::default(), &w).await
        });
    }
}

/// Accept loop for one HTTPS listener: TLS handshake (bounded by the head timeout),
/// then the same request loop as plain HTTP, with `X-Forwarded-Proto: https` and the
/// SNI/Host consistency check.
pub async fn serve_https(accept: LocalAccept, worker: Rc<Worker>, tls: std::sync::Arc<TlsConfigs>) {
    let _alive = rt::AcceptLoop::enter();
    loop {
        let Some(slot) = Slot::wait(&worker).await else { return };
        let Some(Ok((tcp, peer))) = accept.accept_until_shutdown().await else { return };
        let (w, tls) = (worker.clone(), tls.clone());
        rt::spawn(async move {
            let _slot = slot;
            let local = tcp.local_addr().ok();
            let limit = w.svc.opts.head_timeout;
            let Ok(client) = uniproxy_tls::TlsStream::accept_with(tcp, |sni| tls.for_sni(sni), limit).await else { return };
            let sni = client.sni().map(str::to_owned);
            let proto = Proto {
                alpn: (client.alpn() == Some(b"http/1.1")).then_some(b"http/1.1"),
                h2: false,
                client_cert: client.peer_cert_der().map(|c| std::rc::Rc::from(c.as_ref())),
                session: client.negotiated().map(crate::ctx::session_of),
            };
            if client.alpn() == Some(b"h2") {
                crate::h2::serve_h2(client, rt::small_buf_pool().get(), peer, local, Some(sni), proto, w).await;
                return;
            }
            handle(client, peer, local, Some(sni), proto, &w).await;
        });
    }
}

/// The TLS server configurations of the HTTPS listener: the default one, and one per site with
/// client authentication, chosen by SNI after the ClientHello.
pub struct TlsConfigs {
    default: std::sync::Arc<rustls::ServerConfig>,
    /// Exact host names, lowercase.
    exact: std::collections::HashMap<String, std::sync::Arc<rustls::ServerConfig>>,
    /// `*.suffix` hosts: (".suffix", config).
    wildcard: Vec<(String, std::sync::Arc<rustls::ServerConfig>)>,
}

impl TlsConfigs {
    pub fn new(default: std::sync::Arc<rustls::ServerConfig>) -> TlsConfigs {
        TlsConfigs { default, exact: Default::default(), wildcard: Vec::new() }
    }

    /// Uses `cfg` for SNI `host` (`*.example.com` covers one label).
    pub fn add(&mut self, host: &str, cfg: std::sync::Arc<rustls::ServerConfig>) {
        match host.strip_prefix('*') {
            Some(suffix) => self.wildcard.push((suffix.to_ascii_lowercase(), cfg)),
            None => {
                self.exact.insert(host.to_ascii_lowercase(), cfg);
            }
        }
    }

    pub(crate) fn for_sni(&self, sni: Option<&str>) -> std::sync::Arc<rustls::ServerConfig> {
        let Some(name) = sni.map(str::to_ascii_lowercase) else { return self.default.clone() };
        if let Some(c) = self.exact.get(&name) {
            return c.clone();
        }
        for (suffix, c) in &self.wildcard {
            if let Some(label) = name.strip_suffix(suffix.as_str())
                && !label.is_empty()
                && !label.contains('.')
            {
                return c.clone();
            }
        }
        self.default.clone()
    }
}

/// What happened to one request, for the access log.
pub(crate) struct Exchange {
    pub status: u16,
    pub bytes_out: u64,
    pub server: Option<SocketAddr>,
    /// Pool index of the server that handled the request.
    pub server_index: Option<usize>,
    /// Fresh connections only: time to connect.
    pub connect: Option<Duration>,
    /// Time from sending the head to the response head.
    pub ttfb: Option<Duration>,
    pub retries: u32,
    pub term: &'static str,
}

impl Exchange {
    pub(crate) fn new() -> Exchange {
        Exchange { status: 0, bytes_out: 0, server: None, server_index: None, connect: None, ttfb: None, retries: 0, term: "--" }
    }
}

/// Sends a proxy-generated error and records it.
async fn reply<C: AsyncStream>(client: &C, ex: &mut Exchange, status: u16, term: &'static str) {
    let bytes = own_response(status, &[], true);
    ex.status = status;
    ex.bytes_out += bytes.len() as u64;
    ex.term = term;
    let _ = send_bytes(client, bytes).await;
}

/// One client connection counted against this thread's share of `max_connections`.
struct Slot(Rc<Worker>);

/// Client connections open in this process (all threads), for graceful shutdown.
static LIVE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Open client HTTP/HTTPS connections in the process.
pub fn live_connections() -> usize {
    LIVE.load(std::sync::atomic::Ordering::Acquire)
}

impl Slot {
    /// Takes one of the process-wide `limits.max_connections` slots (never above it, even
    /// with every thread racing), or `None` when full.
    fn take(w: &Rc<Worker>) -> Option<Slot> {
        use std::sync::atomic::Ordering;
        let max = w.svc.opts.max_connections as usize;
        let live = &w.svc.live;
        let mut cur = live.load(Ordering::Relaxed);
        loop {
            if cur >= max {
                return None;
            }
            match live.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Relaxed) {
                Ok(_) => break,
                Err(now) => cur = now,
            }
        }
        w.live.set(w.live.get() + 1);
        LIVE.fetch_add(1, Ordering::AcqRel);
        Some(Slot(w.clone()))
    }

    /// Waits for a slot (polling every 10 ms while full: cheap, and only at saturation).
    /// `None` once a graceful shutdown starts.
    async fn wait(w: &Rc<Worker>) -> Option<Slot> {
        loop {
            if rt::shutdown_requested() {
                // Past any limit: what the accept loop still holds (handed connections) must be
                // served, not dropped; the loop ends when there is nothing left.
                w.svc.live.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                w.live.set(w.live.get() + 1);
                LIVE.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                return Some(Slot(w.clone()));
            }
            // Overloaded (an event loop lags by more than 500 ms): accept nothing new until
            // it recovers; what is already accepted finishes.
            if rt::overload::level() < rt::overload::Level::Overload
                && let Some(s) = Slot::take(w)
            {
                return Some(s);
            }
            rt::sleep(Duration::from_millis(10)).await;
        }
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.svc.live.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
        self.0.live.set(self.0.live.get() - 1);
        LIVE.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

/// Request facts kept after the parsed head (which borrows the buffer) is gone.
pub(crate) struct Plan {
    pub(crate) route: usize,
    pub(crate) head: Vec<u8>,
    pub(crate) body: BodyKind,
    pub(crate) method: MethodKind,
    pub(crate) client_close: bool,
    /// Hash of the request part a `uri` / `header:` balance uses.
    pub(crate) hash_key: Option<u64>,
    pub(crate) expect_continue: bool,
    pub(crate) upgrade: bool,
    /// Stick-table entries tracked by the request rules (released when the request ends).
    pub(crate) trackers: Vec<uniproxy_stick::TrackGuard>,
    /// Site index (for its per-thread cache).
    pub(crate) cache_site: usize,
    /// A cache miss that may be stored once the response head is known.
    pub(crate) cache_ticket: Option<Box<uniproxy_cache::StoreTicket>>,
    /// An unsafe request to a cached site: invalidate this URL after a 2xx/3xx answer.
    pub(crate) cache_inval: Option<Box<CacheKey>>,
    /// Accept-Encoding and friends, kept only when the route compresses.
    pub(crate) compress: Option<Box<CompressReq>>,
    /// The request as forwarded, kept only when `http_response` rules need it.
    pub(crate) snapshot: Option<Box<ReqSnapshot>>,
}

/// An owned copy of a request (and its connection) for response rules.
pub(crate) struct ReqSnapshot {
    method: Vec<u8>,
    target: Vec<u8>,
    version: Version,
    headers: Vec<(Vec<u8>, Vec<u8>)>,
    peer: SocketAddr,
    local: Option<SocketAddr>,
    tls: Option<Option<String>>,
    proto: Proto,
}

/// How the client speaks to us: the TLS ALPN protocol and whether this is HTTP/2.
#[derive(Clone, Debug, Default)]
pub(crate) struct Proto {
    pub alpn: Option<&'static [u8]>,
    pub h2: bool,
    /// The client's verified certificate (DER), with mutual TLS.
    pub client_cert: Option<std::rc::Rc<[u8]>>,
    /// The negotiated TLS session; `None` on plain connections.
    pub session: Option<uniproxy_acl::ctx::TlsSession>,
}

impl ReqSnapshot {
    fn of(
        r: &uniproxy_h1::Request<'_, '_>,
        peer: SocketAddr,
        local: Option<SocketAddr>,
        tls: Option<&Option<String>>,
        proto: Proto,
    ) -> Self {
        ReqSnapshot {
            proto,
            method: method_to_bytes(&r.method).to_vec(),
            target: r.target.to_vec(),
            version: r.version,
            headers: r.headers.iter().map(|h| (h.name.to_vec(), h.value.to_vec())).collect(),
            peer,
            local,
            tls: tls.cloned(),
        }
    }
}

fn method_to_bytes<'b>(m: &Method<'b>) -> &'b [u8] {
    match m {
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
    }
}

pub(crate) fn method_from(m: &[u8]) -> Method<'_> {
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

/// A reply built by a rule (deny, return, redirect, auth, tarpit) as HTTP/1.1 bytes.
/// Framing and connection fields from the rule are dropped: we set them ourselves.
pub(crate) fn reply_bytes(r: &uniproxy_rules::Reply, close: bool) -> Vec<u8> {
    let reason = if r.reason.is_empty() { "-" } else { r.reason.as_str() };
    let body: Vec<u8> = match &r.error_page {
        Some(_) => format!("{} {}\n", r.status, reason).into_bytes(),
        None => r.body.clone(),
    };
    let mut out = format!("HTTP/1.1 {} {}\r\n", r.status, reason).into_bytes();
    for (n, v) in &r.headers {
        let banned = [&b"content-length"[..], b"transfer-encoding", b"connection", b"keep-alive", b"upgrade"]
            .iter()
            .any(|b| n.eq_ignore_ascii_case(b));
        if banned {
            continue;
        }
        out.extend_from_slice(n);
        out.extend_from_slice(b": ");
        out.extend_from_slice(v);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(format!("content-length: {}\r\n", body.len()).as_bytes());
    if close {
        out.extend_from_slice(b"connection: close\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(&body);
    out
}

fn reply_step(r: &uniproxy_rules::Reply, close: bool) -> Step {
    let bytes = reply_bytes(r, close);
    match r.delay {
        Some(delay) => Step::Tarpit { bytes, close, delay },
        None => Step::Respond { bytes, close },
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum MethodKind {
    Head,
    Connect,
    Other,
}

pub(crate) enum Step {
    /// Answer from the proxy itself; `close` ends the connection afterwards.
    Respond { bytes: Vec<u8>, close: bool },
    /// A rule needs a password hash checked (off the event loop); decide again with the answer.
    Verify { list: String, header: Option<Vec<u8>> },
    /// Like `Respond`, after holding the client for `delay` (`tarpit`).
    Tarpit { bytes: Vec<u8>, close: bool, delay: Duration },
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
fn prepare(
    w: &Worker,
    data: &[u8],
    peer: SocketAddr,
    local: Option<SocketAddr>,
    tls: Option<&Option<String>>,
    proto: Proto,
    auth_known: &[(String, Option<String>)],
) -> Step {
    let mut hs = [Header::default(); 101];
    let req = match parse_request(data, &w.svc.limits, &mut hs) {
        Ok(Status::Complete { value, .. }) => value,
        Ok(Status::Partial) => return error(400),
        Err(e) => return error(e.status_code()),
    };
    let body = match request_body(&req) {
        Ok(b) => b,
        Err(e) => return error(e.status_code()),
    };
    decide(w, &req, body, peer, local, tls, proto, auth_known)
}

/// Everything after parsing, shared by HTTP/1 and HTTP/2 (which builds the same
/// `Request` from its fields): limits, ACME, redirects, rate limits, SNI check,
/// routing, and the canonical head for the server.
#[allow(clippy::too_many_arguments)]
pub(crate) fn decide(
    w: &Worker,
    req: &uniproxy_h1::Request<'_, '_>,
    body: BodyKind,
    peer: SocketAddr,
    local: Option<SocketAddr>,
    tls: Option<&Option<String>>,
    proto: Proto,
    auth_known: &[(String, Option<String>)],
) -> Step {
    let svc = &w.svc;
    let req = *req;
    if let (BodyKind::Length(n), Some(max)) = (body, svc.opts.max_body)
        && n > max
    {
        return error(413);
    }
    let (authority, origin) = split_target(req.target);
    let host = authority
        .or_else(|| req.headers.iter().find(|h| h.name.eq_ignore_ascii_case(b"host")).map(|h| h.value))
        .unwrap_or(b"");
    let path = match origin.iter().position(|&b| b == b'?') {
        Some(i) => &origin[..i],
        None => origin,
    };
    // ACME HTTP-01 (RFC 8555 8.3): plain HTTP, any Host, before routing and limits.
    if tls.is_none()
        && let Some(store) = &svc.acme
        && let Some(token) = path.strip_prefix(b"/.well-known/acme-challenge/")
    {
        let answer = std::str::from_utf8(token).ok().and_then(|t| store.get(t));
        let close = connection_tokens(req.headers).close || req.version == Version::Http10;
        return match answer {
            Some(key_auth) => Step::Respond { bytes: plain_response(200, &key_auth, close), close },
            None => error(404),
        };
    }
    if is_suspicious_path(path) {
        return error(400);
    }
    // Absolute-form: RFC 9112 says to use the target's authority and ignore Host, but a
    // Host that disagrees is a classic way to make two components route differently;
    // reject it like HAProxy does.
    if let Some(a) = authority
        && let Some(h) = req.headers.iter().find(|h| h.name.eq_ignore_ascii_case(b"host"))
        && !h.value.eq_ignore_ascii_case(a)
    {
        return error(400);
    }
    let Some(site) = svc.router.site(host) else { return error(404) };
    // Plain HTTP for a site that has HTTPS: send it there (Caddy's default). Before the
    // rate limit, so redirects do not consume a client's budget.
    if tls.is_none()
        && let Some(port) = svc.https_port
        && svc.https_sites.get(site.index()).copied().unwrap_or(false)
        && svc.router.site_config(site).http == uniproxy_config::model::HttpMode::Redirect
    {
        let mut location = format!("https://{}", String::from_utf8_lossy(host_without_port(host)));
        if port != 443 {
            location.push_str(&format!(":{port}"));
        }
        location.push_str(&String::from_utf8_lossy(origin));
        let close = connection_tokens(req.headers).close || req.version == Version::Http10;
        return Step::Respond { bytes: own_response(308, &[("location", &location)], close), close };
    }
    if let Some(lim) = &svc.rate_limits[site.index()] {
        let key = match &lim.key {
            uniproxy_config::model::RateKey::Ip => Some(uniproxy_stick::StickKey::Ip(peer.ip())),
            uniproxy_config::model::RateKey::Header(name) => req
                .headers
                .iter()
                .find(|h| h.name.eq_ignore_ascii_case(name.as_bytes()))
                .map(|h| uniproxy_stick::StickKey::Bytes(h.value.into())),
        };
        if let Some(key) = key {
            let now_ms = rt::now().saturating_duration_since(svc.epoch).as_millis() as u64;
            if let uniproxy_stick::Decision::Deny { retry_after } = lim.limiter.check(&key, now_ms) {
                let secs = retry_after.as_secs() + u64::from(retry_after.subsec_nanos() > 0);
                let close = connection_tokens(req.headers).close || req.version == Version::Http10;
                return Step::Respond {
                    bytes: own_response(429, &[("retry-after", &secs.max(1).to_string())], close),
                    close,
                };
            }
        }
    }
    // Domain fronting: the certificate was chosen for the SNI name; the request must be
    // for the same site (RFC 9110 7.4 allows 421 Misdirected Request here).
    if let Some(Some(sni)) = tls
        && svc.router.site(sni.as_bytes()) != Some(site)
    {
        return error(421);
    }
    // Mutual TLS: a site that requires a client certificate is never served on a connection
    // without one (no SNI, so the handshake did not ask for it).
    if tls.is_some() && svc.client_auth_required[site.index()] && proto.client_cert.is_none() {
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
    let flags = connection_tokens(req.headers);
    let client_close = flags.close || req.version == Version::Http10;

    // http-request rules: the site's first (they may rewrite what the route is chosen by),
    // then the route's. Nothing runs when no rules are configured.
    let auth_header = req.headers.iter().find(|h| h.name.eq_ignore_ascii_case(b"authorization")).map(|h| h.value);
    let auth = crate::ctx::AuthCtx {
        lists: &svc.userlists,
        header: auth_header,
        known: auth_known,
        pending: std::cell::RefCell::new(None),
    };
    let stick = (!svc.stick_tables.is_empty())
        .then(|| crate::stick::StickState::new(&svc.stick_tables, rt::now().saturating_duration_since(svc.epoch).as_millis() as u64));
    let mut base = crate::ctx::ReqCtx {
        stick: stick.as_ref(),
        conn: crate::ctx::ConnInfo {
            peer,
            local,
            tls,
            alpn: proto.alpn,
            client_cert: proto.client_cert.as_deref(),
            session: proto.session,
        },
        req: &req,
        auth: (!svc.userlists.is_empty()).then_some(&auth),
        h2: proto.h2,
        counters: crate::ctx::Counters { thread: w.thread_index, pool: None },
    };
    let mut edits: Option<uniproxy_rules::Edits> = None;
    let mut scratch = uniproxy_acl::conv::Scratch::default();
    let site_rules = &svc.site_rules[site.index()];
    if !site_rules.req.is_empty() {
        let e = edits.get_or_insert_with(Default::default);
        let v = site_rules.req.eval(&base, &mut scratch, e);
        if let Some(list) = auth.pending.borrow_mut().take() {
            return Step::Verify { list, header: auth_header.map(<[u8]>::to_vec) };
        }
        if let uniproxy_rules::Verdict::Respond(r) = v {
            if let Some(st) = &stick {
                crate::stick::on_response(&st.take_trackers(), r.status, 0, st.now_ms);
            }
            return reply_step(&r, client_close);
        }
    }
    let route = {
        let e = edits.as_ref();
        let r_target: &[u8] = e.and_then(|e| e.uri()).unwrap_or(req.target);
        let r_origin = split_target(r_target).1;
        let (r_path, r_query) = match r_origin.iter().position(|&b| b == b'?') {
            Some(i) => (&r_origin[..i], &r_origin[i + 1..]),
            None => (r_origin, &b""[..]),
        };
        if is_suspicious_path(r_path) {
            return error(400); // a rewrite must not produce a confusing path either
        }
        let r_method: &[u8] = e.and_then(|e| e.method()).unwrap_or(method_bytes);
        let r_headers: Vec<Header<'_>>;
        let headers: &[Header<'_>] = match e.and_then(|e| e.request_headers()) {
            Some(list) => {
                r_headers = list.iter().map(|(n, v)| Header { name: n, value: v }).collect();
                &r_headers
            }
            None => req.headers,
        };
        let view = RequestView { method: r_method, path: r_path, query: r_query, headers: &Headers(headers) };
        let Some(route) = svc.router.route(site, &view) else { return error(404) };
        route
    };
    let route_req_rules = &svc.route_rules[route.index()].0;
    if let RouteRt::Proxy { pool, .. } = &svc.routes[route.index()] {
        base.counters.pool = Some(pool);
    }
    if !route_req_rules.is_empty() {
        let e = edits.get_or_insert_with(Default::default);
        let v = route_req_rules.eval(&base, &mut scratch, e);
        if let Some(list) = auth.pending.borrow_mut().take() {
            return Step::Verify { list, header: auth_header.map(<[u8]>::to_vec) };
        }
        if let uniproxy_rules::Verdict::Respond(r) = v {
            if let Some(st) = &stick {
                crate::stick::on_response(&st.take_trackers(), r.status, 0, st.now_ms);
            }
            return reply_step(&r, client_close);
        }
    }
    // The request as the rules left it.
    let fin_headers: Option<Vec<Header<'_>>> = edits
        .as_ref()
        .and_then(|e| e.request_headers())
        .map(|list| list.iter().map(|(n, v)| Header { name: n, value: v }).collect());
    let fin_req = uniproxy_h1::Request {
        method: edits.as_ref().and_then(|e| e.method()).map_or(req.method, method_from),
        target: edits.as_ref().and_then(|e| e.uri()).unwrap_or(req.target),
        version: req.version,
        headers: fin_headers.as_deref().unwrap_or(req.headers),
    };
    let host: &[u8] = match &fin_headers {
        Some(hs) => hs.iter().find(|h| h.name.eq_ignore_ascii_case(b"host")).map_or(host, |h| h.value),
        None => host,
    };
    let resp_rules = !svc.route_rules[route.index()].1.is_empty() || !site_rules.resp.is_empty();
    let snapshot = resp_rules.then(|| Box::new(ReqSnapshot::of(&fin_req, peer, local, tls, proto.clone())));
    match &svc.routes[route.index()] {
        RouteRt::Redirect { to, code } => Step::Respond {
            bytes: own_response(*code, &[("location", to)], client_close),
            close: client_close,
        },
        RouteRt::Proxy { .. } => {
            if req.method == Method::Connect {
                return error(501); // forward proxying is not a reverse proxy's job
            }
            let wants_upgrade = flags.upgrade && req.headers.iter().any(|h| h.name.eq_ignore_ascii_case(b"upgrade"));
            // A protocol switch is a bodiless GET (RFC 6455 4.1); anything else would let
            // body bytes be read as the new protocol's data after the 101.
            if wants_upgrade && (req.method != Method::Get || body != BodyKind::None) {
                return error(400);
            }
            let upgrade = wants_upgrade;
            // Response cache: answer a hit here; a miss carries a ticket to store the answer.
            let mut cache_ticket = None;
            let mut cache_inval = None;
            if !upgrade
                && let Some(cache) = w.caches[site.index()].as_ref()
            {
                let hdrs: Vec<(&[u8], &[u8])> = fin_req.headers.iter().map(|h| (h.name, h.value)).collect();
                let key = CacheKey::of(tls.is_some(), host, fin_req.target);
                let view = uniproxy_cache::RequestView {
                    method: method_to_bytes(&fin_req.method),
                    scheme: &key.scheme,
                    host: &key.host,
                    target: &key.target,
                    version_at_least_1_1: fin_req.version == Version::Http11 || proto.h2,
                    has_body: !matches!(body, BodyKind::None | BodyKind::Length(0)),
                    headers: &hdrs,
                };
                match cache.lookup(&view, unix_now()) {
                    uniproxy_cache::Lookup::Hit(c) | uniproxy_cache::Lookup::NotModified(c) => {
                        return Step::Respond { bytes: cached_bytes(&c, client_close), close: client_close };
                    }
                    uniproxy_cache::Lookup::Miss(t) => cache_ticket = Some(Box::new(t)),
                    uniproxy_cache::Lookup::Bypass => {
                        let safe = matches!(fin_req.method, Method::Get | Method::Head | Method::Options | Method::Trace);
                        if !safe {
                            cache_inval = Some(Box::new(key));
                        }
                    }
                }
            }
            let rules = svc.router.route_config(route);
            let mut head = Vec::with_capacity(512);
            head::request_head(
                &fin_req,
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
                snapshot,
                trackers: stick.as_ref().map(crate::stick::StickState::take_trackers).unwrap_or_default(),
                cache_site: site.index(),
                hash_key: match &svc.routes[route.index()] {
                    RouteRt::Proxy { hash_by: Some(h), .. } => h.key(fin_req.target, fin_req.headers),
                    _ => None,
                },
                cache_ticket,
                cache_inval,
                compress: match &svc.routes[route.index()] {
                    RouteRt::Proxy { compress: Some(_), .. } => Some(Box::new(CompressReq {
                        accept: fin_req
                            .headers
                            .iter()
                            .filter(|h| h.name.eq_ignore_ascii_case(b"accept-encoding"))
                            .map(|h| h.value.to_vec())
                            .collect(),
                        head: fin_req.method == Method::Head,
                        http11: fin_req.version == Version::Http11 || proto.h2,
                    })),
                    _ => None,
                },
            })
        }
    }
}

async fn handle<C: AsyncStream + 'static>(
    client: C,
    peer: SocketAddr,
    local: Option<SocketAddr>,
    tls: Option<Option<String>>,
    proto: Proto,
    w: &Rc<Worker>,
) {
    let fe_id = if tls.is_some() { w.svc.ids.https } else { w.svc.ids.http };
    w.stats.frontend(fe_id).connection_opened(w.svc.stats.now_ms());
    struct Closed<'a>(&'a Worker, uniproxy_stats::FrontendId);
    impl Drop for Closed<'_> {
        fn drop(&mut self) {
            self.0.stats.frontend(self.1).connection_closed();
        }
    }
    let _closed = Closed(w, fe_id);
    let opts = &w.svc.opts;
    let mut inbuf = Some(rt::small_buf_pool().get());
    let mut first = true;
    loop {
        // Between requests an empty connection keeps only a small buffer.
        if inbuf.as_ref().is_some_and(|b| b.is_empty() && b.capacity() > 2 * 1024) {
            inbuf = Some(rt::small_buf_pool().get());
        }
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
        // h2c with prior knowledge: the HTTP/2 preface instead of a request line.
        if first && crate::h2::is_h2_preface(inbuf.as_ref().expect("buffer").as_slice()) {
            drop(_closed);
            let buf = inbuf.take().expect("buffer");
            crate::h2::serve_h2(client, buf, peer, local, tls, proto.clone(), w.clone()).await;
            return;
        }
        first = false;
        let started = rt::now();
        let data = &inbuf.as_ref().expect("buffer").as_slice()[..head_len];
        let line = w.log.as_ref().map(|_| request_line(data));
        let mut known: Vec<(String, Option<String>)> = Vec::new();
        let mut step = prepare(w, data, peer, local, tls.as_ref(), proto.clone(), &known);
        // Userlist checks that need a hash run off-thread; then decide again. Bounded: each
        // round settles one more userlist.
        while let Step::Verify { list, header } = step {
            let user = match w.svc.userlists.get(&list) {
                Some(ul) if known.len() < 16 => crate::authpool::verify(ul.clone(), header).await,
                _ => None,
            };
            known.push((list, user));
            let data = &inbuf.as_ref().expect("buffer").as_slice()[..head_len];
            step = prepare(w, data, peer, local, tls.as_ref(), proto.clone(), &known);
        }
        inbuf.as_mut().expect("buffer").advance(head_len);
        let mut ex = Exchange::new();
        let route = match &step {
            Step::Proxy(plan) => Some(plan.route),
            Step::Respond { .. } | Step::Tarpit { .. } | Step::Verify { .. } => None,
        };
        let step = match step {
            Step::Tarpit { bytes, close, delay } => {
                rt::sleep(delay).await;
                Step::Respond { bytes, close }
            }
            other => other,
        };
        let keep = match step {
            Step::Tarpit { .. } | Step::Verify { .. } => unreachable!("resolved above"),
            Step::Respond { bytes, close } => {
                ex.status = status_of(&bytes);
                ex.bytes_out = bytes.len() as u64;
                ex.term = if ex.status >= 400 { "PR" } else { "--" };
                send_bytes(&client, bytes).await.is_ok() && !close
            }
            Step::Proxy(plan) => proxy(&client, &mut inbuf, plan, peer, w, &mut ex).await,
        };
        record_stats(w, fe_id, route, &ex, started);
        if let (Some(log), Some(line)) = (&w.log, &line) {
            write_log(w, log, peer, local, tls.is_some(), route, line, &ex, started);
        }
        // Under pressure (a loop lags), idle keep-alive connections are not kept: closing
        // after the response sheds load without refusing anyone.
        if !keep || rt::shutdown_requested() || rt::overload::level() >= rt::overload::Level::Pressure {
            return;
        }
    }
}

pub(crate) fn record_stats(w: &Worker, fe_id: uniproxy_stats::FrontendId, route: Option<usize>, ex: &Exchange, started: std::time::Instant) {
    let now_ms = w.svc.stats.now_ms();
    let fe = w.stats.frontend(fe_id);
    fe.request(now_ms);
    fe.response(ex.status);
    fe.bytes_out(ex.bytes_out);
    match ex.status {
        429 => fe.denied(),
        400..=499 if ex.term == "PR" => fe.error(),
        _ => {}
    }
    let Some(r) = route else { return };
    let total = rt::now().saturating_duration_since(started);
    let apply = |c: uniproxy_stats::BackendCounters<'_>| {
        c.request(now_ms);
        c.bytes_out(ex.bytes_out);
        if ex.status != 0 {
            c.response(ex.status);
        }
        for _ in 0..ex.retries {
            c.retry();
        }
        match ex.term {
            "SC" => c.connect_error(),
            "SH" | "SD" | "sH" => c.response_error(),
            _ => {}
        }
        if let Some(d) = ex.connect {
            c.connect_time(d);
        }
        if let Some(d) = ex.ttfb {
            c.response_time(d);
        }
        c.total_time(total);
    };
    apply(w.stats.backend(w.svc.ids.backends[r]));
    if let Some(i) = ex.server_index {
        apply(w.stats.server(w.svc.ids.servers[r][i]));
    }
}

/// `example.com:8080` → `example.com`; `[::1]:80` → `[::1]`.
fn host_without_port(host: &[u8]) -> &[u8] {
    if host.first() == Some(&b'[') {
        return match host.iter().position(|&b| b == b']') {
            Some(i) => &host[..=i],
            None => host,
        };
    }
    match host.iter().rposition(|&b| b == b':') {
        Some(i) => &host[..i],
        None => host,
    }
}

fn plain_response(status: u16, body: &str, close: bool) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status} OK\r\ncontent-type: text/plain\r\ncontent-length: {}\r\n{}\r\n{body}",
        body.len(),
        if close { "connection: close\r\n" } else { "" }
    )
    .into_bytes()
}

/// Method and target of the raw request line (for the log; copies only when logging).
/// Method, target and version of the request line, for the access log.
pub(crate) struct LogLine {
    pub method: String,
    pub target: String,
    pub version: String,
}

fn request_line(data: &[u8]) -> LogLine {
    let line = data.split(|&b| b == b'\r').next().unwrap_or(b"");
    let mut parts = line.splitn(3, |&b| b == b' ');
    let mut part = |d: &'static [u8]| String::from_utf8_lossy(parts.next().unwrap_or(d)).into_owned();
    LogLine { method: part(b"-"), target: part(b"-"), version: part(b"") }
}

/// What the HAProxy log-format aliases see of one exchange.
struct AccessInfo<'a> {
    w: &'a Worker,
    peer: SocketAddr,
    local: Option<SocketAddr>,
    tls: bool,
    backend: &'a str,
    server: Option<String>,
    method: &'a str,
    target: &'a str,
    version: &'a str,
    ex: &'a Exchange,
    accept: std::time::SystemTime,
    total_ms: i64,
}

impl uniproxy_rules::logfmt::LogInfo for AccessInfo<'_> {
    fn accept_date(&self) -> Option<uniproxy_rules::logfmt::LogTime> {
        let d = self.accept.duration_since(std::time::UNIX_EPOCH).ok()?;
        Some(uniproxy_rules::logfmt::LogTime { secs: d.as_secs() as i64, millis: d.subsec_millis() })
    }
    fn request_date(&self) -> Option<uniproxy_rules::logfmt::LogTime> {
        self.accept_date()
    }
    fn local_utc_offset(&self) -> i32 {
        // The zone offset changes twice a year at most: look it up once a minute per thread.
        thread_local! {
            static OFFSET: std::cell::Cell<(i64, i32)> = const { std::cell::Cell::new((i64::MIN, 0)) };
        }
        let now = self.accept.duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64);
        OFFSET.with(|c| {
            let (minute, off) = c.get();
            if minute == now / 60 {
                return off;
            }
            let off = uniproxy_io::utc_offset_secs(now);
            c.set((now / 60, off));
            off
        })
    }
    fn t_handshake(&self) -> Option<i64> {
        Some(0)
    }
    fn t_idle(&self) -> Option<i64> {
        Some(0)
    }
    fn t_request(&self) -> Option<i64> {
        Some(0)
    }
    fn t_queue(&self) -> Option<i64> {
        self.ex.server.map(|_| 0)
    }
    fn t_connect(&self) -> Option<i64> {
        match (self.ex.server, self.ex.connect) {
            (Some(_), Some(c)) => Some(c.as_millis() as i64),
            (Some(_), None) => Some(0), // reused connection
            (None, _) => None,
        }
    }
    fn t_response(&self) -> Option<i64> {
        self.ex.ttfb.map(|d| d.as_millis() as i64)
    }
    fn t_active(&self) -> Option<i64> {
        Some(self.total_ms)
    }
    fn t_total(&self) -> Option<i64> {
        Some(self.total_ms)
    }
    fn t_user(&self) -> Option<i64> {
        Some(self.total_ms)
    }
    fn status(&self) -> Option<u32> {
        (self.ex.status != 0).then_some(u32::from(self.ex.status))
    }
    fn bytes_read(&self) -> Option<u64> {
        Some(self.ex.bytes_out)
    }
    fn bytes_uploaded(&self) -> Option<u64> {
        Some(0)
    }
    fn frontend_name(&self) -> Option<&[u8]> {
        Some(if self.tls { b"https" } else { b"http" })
    }
    fn frontend_ssl(&self) -> bool {
        self.tls
    }
    fn backend_name(&self) -> Option<&[u8]> {
        Some(self.backend.as_bytes())
    }
    fn server_name(&self) -> Option<&[u8]> {
        self.server.as_deref().map(str::as_bytes)
    }
    fn term_state(&self) -> Option<[u8; 2]> {
        let t = self.ex.term.as_bytes();
        (t.len() == 2).then(|| [t[0], t[1]])
    }
    fn actconn(&self) -> Option<u64> {
        Some((live_connections() + uniproxy_core::tcp::live_connections()) as u64)
    }
    fn feconn(&self) -> Option<u64> {
        Some(live_connections() as u64)
    }
    fn retries(&self) -> Option<u32> {
        Some(self.ex.retries)
    }
    fn pid(&self) -> Option<u32> {
        Some(std::process::id())
    }
    fn thread_id(&self) -> Option<u32> {
        Some(self.w.thread_index as u32)
    }
    fn client_addr(&self) -> Option<SocketAddr> {
        Some(self.peer)
    }
    fn frontend_addr(&self) -> Option<SocketAddr> {
        self.local
    }
    fn server_addr(&self) -> Option<SocketAddr> {
        self.ex.server
    }
    fn method(&self) -> Option<&[u8]> {
        Some(self.method.as_bytes())
    }
    fn uri(&self) -> Option<&[u8]> {
        Some(self.target.as_bytes())
    }
    fn http_version(&self) -> Option<&[u8]> {
        // The aliases print "HTTP/" themselves.
        let v = self.version.strip_prefix("HTTP/").unwrap_or(self.version);
        (!v.is_empty()).then_some(v.as_bytes())
    }
}

/// The little `%[...]` sees in an access-log line: the connection and the request line.
struct LogCtx<'a>(&'a AccessInfo<'a>);

impl uniproxy_acl::ctx::Ctx for LogCtx<'_> {
    fn src(&self) -> Option<SocketAddr> {
        Some(self.0.peer)
    }
    fn dst(&self) -> Option<SocketAddr> {
        self.0.local
    }
    fn ssl_fc(&self) -> bool {
        self.0.tls
    }
    fn method(&self) -> Option<&[u8]> {
        Some(self.0.method.as_bytes())
    }
    fn url(&self) -> Option<&[u8]> {
        Some(self.0.target.as_bytes())
    }
    fn status(&self) -> Option<u16> {
        Some(self.0.ex.status)
    }
}

fn status_of(resp: &[u8]) -> u16 {
    resp.get(9..12).and_then(|d| std::str::from_utf8(d).ok()?.parse().ok()).unwrap_or(0)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn write_log(
    w: &Worker,
    log: &uniproxy_log::LogHandle,
    peer: SocketAddr,
    local: Option<SocketAddr>,
    tls: bool,
    route: Option<usize>,
    line: &LogLine,
    ex: &Exchange,
    started: std::time::Instant,
) {
    let backend = route.map_or("-", |r| w.svc.route_names[r].as_str());
    let (method, target, version) = (line.method.as_str(), line.target.as_str(), line.version.as_str());
    if let Some(fmt) = &w.svc.log_fmt {
        let total = rt::now().saturating_duration_since(started);
        let info = AccessInfo {
            w,
            peer,
            local,
            tls,
            backend,
            server: ex.server.map(|s| s.to_string()),
            method,
            target,
            version,
            ex,
            accept: std::time::SystemTime::now() - total,
            total_ms: total.as_millis() as i64,
        };
        LOG_SCRATCH.with(|cell| {
            let (out, scratch) = &mut *cell.borrow_mut();
            out.clear();
            fmt.render_log(&LogCtx(&info), &info, scratch, out);
            log.log(|lb| lb.push_logline(out));
        });
        return;
    }
    let rec = uniproxy_log::AccessRecord {
        ts: std::time::SystemTime::now(),
        client: peer,
        frontend: if tls { "https" } else { "http" },
        backend,
        server: ex.server,
        method,
        path: target,
        status: ex.status,
        bytes_in: 0,
        bytes_out: ex.bytes_out,
        duration: rt::now().saturating_duration_since(started),
        termination: ex.term,
    };
    match w.svc.log_format {
        uniproxy_config::model::LogFormat::Json => log.log(|lb| uniproxy_log::format_json(&rec, lb)),
        uniproxy_config::model::LogFormat::Default | uniproxy_config::model::LogFormat::Haproxy(_) => {
            log.log(|lb| uniproxy_log::format_default(&rec, lb))
        }
    }
}

thread_local! {
    /// The line and sample scratch of the log-format access log, reused per thread.
    static LOG_SCRATCH: std::cell::RefCell<(Vec<u8>, uniproxy_acl::conv::Scratch)> =
        std::cell::RefCell::new((Vec::with_capacity(512), uniproxy_acl::conv::Scratch::default()));
}

/// A server connection for this request: an idle one when the request has no body
/// (it can be replayed if the idle connection turns out dead), else a fresh one.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn acquire(
    picker: &Picker,
    w: &Worker,
    client_ip: std::net::IpAddr,
    allow_idle: bool,
    connect: Duration,
    queue: Duration,
    hash_key: Option<u64>,
    retries: u32,
    ex: &mut Exchange,
) -> Option<(uniproxy_core::upstream::Upstream, Lease, bool)> {
    let mut avoid = Vec::new();
    for attempt in 0..=retries {
        let lease = match picker.pick_wait_keyed(client_ip, hash_key, &avoid, queue).await {
            Ok(l) => l,
            Err(uniproxy_core::lb::PickError::QueueTimeout) => {
                ex.term = "sQ"; // HAProxy: server-side timeout while queued
                return None;
            }
            Err(uniproxy_core::lb::PickError::NoServer) => return None,
        };
        let addr = lease.server().addr;
        ex.retries = attempt;
        if allow_idle && let Some(c) = w.idle.take(addr, rt::now()) {
            return Some((c, lease, true));
        }
        let t = std::time::Instant::now();
        match uniproxy_core::upstream::connect(addr, lease.server().tls.as_ref(), connect).await {
            Ok(c) => {
                ex.connect = Some(t.elapsed());
                return Some((c, lease, false));
            }
            _ => avoid.push(lease.index()),
        }
    }
    None
}

/// How long to wait for a server's `100 Continue` before sending the body anyway.
const EXPECT_WAIT: Duration = Duration::from_secs(1);

/// Proxies one request. Returns whether the client connection stays open.
async fn proxy<C: AsyncStream>(
    client: &C,
    inbuf: &mut Option<Buf>,
    mut plan: Plan,
    peer: SocketAddr,
    w: &Worker,
    ex: &mut Exchange,
) -> bool {
    let RouteRt::Proxy { connect, request, idle, queue, .. } = &w.svc.routes[plan.route] else { unreachable!() };
    let (connect, request, idle, queue) = (*connect, *request, *idle, *queue);
    let picker = w.pickers[plan.route].as_ref().expect("picker for proxy route");
    let bodiless = matches!(plan.body, BodyKind::None);

    // Malformed chunked framing that is already here is refused before any server is
    // contacted.
    if plan.body == BodyKind::Chunked
        && !crate::io::chunked_prefix_ok(inbuf.as_ref().expect("buffer").as_slice(), &w.svc.limits)
    {
        reply(client, ex, 400, "CR").await;
        return false;
    }

    // A client must not send anything after an Upgrade request before the 101 (RFC 6455
    // 4.1). Bytes already here would either be read as a pipelined request or be tunnelled
    // unparsed after a 101, past every rule: refuse, as HAProxy does.
    if plan.upgrade && inbuf.as_ref().is_some_and(|b| !b.is_empty()) {
        reply(client, ex, 400, "CR").await;
        return false;
    }

    // Bodies stream through a full-size buffer, not the small head buffer.
    if !bodiless && inbuf.as_ref().is_some_and(|b| b.capacity() < 16 * 1024) {
        let b = inbuf.take().expect("buffer");
        *inbuf = Some(crate::io::grow(b, 16 * 1024));
    }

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
    let (server, lease, backend_reused, mut sbuf, resp_head_len) = loop {
        let Some((server, lease, reused)) = acquire(picker, w, peer.ip(), allow_idle, connect, queue, plan.hash_key, 3, ex).await else {
            let term = if ex.term == "sQ" { "sQ" } else { "SC" };
            reply(client, ex, 503, term).await;
            return false;
        };
        ex.server = Some(lease.server().addr);
        ex.server_index = Some(lease.index());
        let sent_at = std::time::Instant::now();
        if server.send_all(Buf::from_vec(plan.head.clone())).await.0.is_err() {
            if reused {
                allow_idle = false;
                continue;
            }
            reply(client, ex, 502, "SH").await;
            return false;
        }

        let mut sbuf = Some(rt::buf_pool().get());
        let mut early_final = None;
        // Body bytes the server has not received yet (an empty or already-sent body needs no
        // 100 Continue, and an early final answer then leaves nothing unread).
        let body_left = match plan.body {
            BodyKind::Length(n) => n > sent_body,
            BodyKind::Chunked => true,
            BodyKind::None | BodyKind::UntilClose => false,
        };
        // Wait for 100 Continue (or a final answer) before forwarding the body, but only
        // while the client is waiting too (nothing of the body has arrived), and at most
        // EXPECT_WAIT: a server that ignores Expect would otherwise wait for the body while
        // we wait for its 100 (RFC 9110 10.1.1 lets the body go after a reasonable time).
        let client_waits = inbuf.as_ref().is_none_or(|b| b.is_empty());
        if plan.expect_continue && body_left && client_waits {
            match read_head(&server, &mut sbuf, w.svc.opts.max_response_head, EXPECT_WAIT).await {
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
                Err(HeadError::Timeout { started: false }) => {
                    // No 100: send the body anyway. The cancelled read took the buffer with
                    // it; nothing had arrived, so a fresh one loses nothing.
                    if sbuf.is_none() {
                        sbuf = Some(rt::buf_pool().get());
                    }
                }
                Err(e) => return fail_head(client, ex, e).await,
            }
        }
        if let Some(n) = early_final {
            // The server answered without wanting the body: relay, then close the client
            // since its unread body would be taken for the next request.
            plan.client_close = true;
            break (server, lease, reused, sbuf, n);
        }

        // Request body.
        let body = match plan.body {
            BodyKind::Length(n) => forward_length(client, &server, inbuf, n - sent_body, idle, None).await.map(drop),
            BodyKind::Chunked => {
                forward_chunked(client, &server, inbuf, &w.svc.limits, w.svc.opts.max_body, idle, None).await.map(drop)
            }
            BodyKind::None | BodyKind::UntilClose => Ok(()),
        };
        if let Err(e) = body {
            let status = match e {
                BodyError::Framing(_) => 400,
                BodyError::TooLarge => 413,
                BodyError::Timeout => 408,
                BodyError::Source => {
                    ex.term = "CD";
                    return false;
                }
                BodyError::Sink => 502,
            };
            reply(client, ex, status, "CR").await;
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
                Err(e) => return fail_head(client, ex, e).await,
            }
        };
        match n.take() {
            Some(n) => {
                ex.ttfb = Some(sent_at.elapsed());
                break (server, lease, reused, sbuf, n);
            }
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
            reply(client, ex, 502, "SH").await;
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
            reply(client, ex, 502, "SH").await;
            return false;
        }
    };
    let switching = resp.status == 101;
    if switching && !plan.upgrade {
        reply(client, ex, 502, "SH").await;
        return false;
    }
    let server_close = connection_tokens(resp.headers).close || resp.version == Version::Http10;
    let mut close_client = plan.client_close || rbody == BodyKind::UntilClose;
    ex.status = resp.status;
    // http_response rules (not on a protocol switch: the 101 belongs to the upgrade).
    let edited = if switching {
        RespRules::Unchanged
    } else {
        response_rules(w, plan.route, &plan.snapshot, &resp, Some(backend_view(&server, &lease, backend_reused)))
    };
    let (ehs, ereason);
    let resp = match &edited {
        RespRules::Unchanged => resp,
        RespRules::Reply(r) => {
            // The backend response is discarded together with its connection.
            let bytes = reply_bytes(r, plan.client_close);
            ex.status = r.status;
            ex.term = "PR";
            ex.bytes_out = bytes.len() as u64;
            drop(lease);
            return send_bytes(client, bytes).await.is_ok() && !plan.client_close;
        }
        RespRules::Edited { status, reason, headers } => {
            ehs = headers.as_ref().map(|l| l.iter().map(|(n, v)| Header { name: n, value: v }).collect::<Vec<_>>());
            ereason = match (status, reason) {
                (_, Some(r)) => r.as_bytes().to_vec(),
                (Some(code), None) => uniproxy_rules::eval::reason_phrase(*code).as_bytes().to_vec(),
                (None, None) => resp.reason.to_vec(),
            };
            let st = status.unwrap_or(resp.status);
            ex.status = st;
            uniproxy_h1::Response { version: resp.version, status: st, reason: &ereason, headers: ehs.as_deref().unwrap_or(resp.headers) }
        }
    };
    // Compression: the client then gets the coded body chunked, whatever the server's framing.
    let mut coding = if switching { None } else { compression(w, plan.route, plan.compress.as_deref(), &resp, rbody) };
    let chs;
    let resp = match &coding {
        Some(c) => {
            chs = c.headers.iter().map(|(n, v)| Header { name: n, value: v }).collect::<Vec<_>>();
            close_client = plan.client_close;
            uniproxy_h1::Response { headers: &chs, ..resp }
        }
        None => resp,
    };
    let client_body = if coding.is_some() { BodyKind::Chunked } else { rbody };
    let mut out = Vec::with_capacity(resp_head_len + 64);
    let route_cfg = w.svc.router.route_config(uniproxy_route::RouteId::from_index(plan.route));
    let site_cfg = w.svc.router.site_config(w.svc.router.site_of(uniproxy_route::RouteId::from_index(plan.route)));
    head::response_head(
        &resp,
        client_body,
        close_client,
        switching,
        if coding.is_some() { None } else { keep_length(&resp, rbody) },
        &[&site_cfg.response_headers, &route_cfg.response_headers],
        &mut out,
    );
    sbuf.as_mut().expect("buffer").advance(resp_head_len);

    // A cache miss: offer the head as the client will see it; the body is tapped below.
    let mut writer = match plan.cache_ticket.take() {
        Some(t) if !switching => head_fields(&out).and_then(|(status, fields)| {
            let pairs: Vec<(&[u8], &[u8])> = fields.iter().map(|(n, v)| (n.as_slice(), v.as_slice())).collect();
            t.accept_head(&uniproxy_cache::ResponseView { status, headers: &pairs }, unix_now())
        }),
        _ => None,
    };
    if let Some(key) = plan.cache_inval.take()
        && (200..400).contains(&ex.status)
        && let Some(cache) = w.caches[plan.cache_site].as_ref()
    {
        cache.invalidate(&key.view());
    }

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
    if let BodyKind::Length(n) = rbody
        && coding.is_none()
    {
        let b = sbuf.as_mut().expect("buffer");
        let take = (b.len() as u64).min(n) as usize;
        if take <= 16 * 1024 {
            out.extend_from_slice(&b.as_slice()[..take]);
            if let Some(wr) = writer.as_mut() {
                wr.body(&b.as_slice()[..take]);
            }
            b.advance(take);
            remaining = BodyKind::Length(n - take as u64);
        }
    }
    ex.bytes_out += out.len() as u64;
    if send_bytes(client, out).await.is_err() {
        ex.term = "CD";
        return false;
    }
    let mut tapf;
    let tap: crate::io::Tap<'_> = match writer.as_mut() {
        Some(wr) => {
            tapf = |d: &[u8]| {
                wr.body(d);
            };
            Some(&mut tapf)
        }
        None => None,
    };
    let body = match (remaining, &mut coding) {
        (body, Some(c)) => {
            crate::io::forward_encoded(&server, client, &mut sbuf, body, &limits, &mut c.encoder, idle, tap).await
        }
        (BodyKind::None | BodyKind::Length(0), None) => Ok(0),
        (BodyKind::Length(n), None) => forward_length(&server, client, &mut sbuf, n, idle, tap).await,
        (BodyKind::Chunked, None) => forward_chunked(&server, client, &mut sbuf, &limits, None, idle, tap).await,
        (BodyKind::UntilClose, None) => forward_until_close(&server, client, &mut sbuf, idle, tap).await,
    };
    if body.is_ok()
        && let Some(wr) = writer
    {
        wr.finish(unix_now()); // a cut response is never stored: the writer is just dropped
    }
    drop(coding); // frees the compression slot
    match body {
        Ok(n) => ex.bytes_out += n,
        Err(_) => {
            ex.term = "SD"; // the response is cut; the client can only see the connection end
            return false;
        }
    }

    if !plan.trackers.is_empty() {
        let now = rt::now().saturating_duration_since(w.svc.epoch).as_millis() as u64;
        crate::stick::on_response(&plan.trackers, ex.status, ex.bytes_out, now);
    }

    // Reuse the server connection when it ended cleanly with nothing extra pending.
    let clean = !server_close && rbody != BodyKind::UntilClose && sbuf.as_ref().is_some_and(|b| b.is_empty());
    if clean {
        w.idle.put(lease.server().addr, server, rt::now());
    }
    drop(lease);
    !close_client
}

/// The primary cache key: scheme, lowercased host without port, target.
pub(crate) struct CacheKey {
    scheme: Vec<u8>,
    host: Vec<u8>,
    target: Vec<u8>,
}

impl CacheKey {
    fn of(tls: bool, host: &[u8], target: &[u8]) -> CacheKey {
        CacheKey {
            scheme: if tls { b"https".to_vec() } else { b"http".to_vec() },
            host: host_without_port(host).to_ascii_lowercase(),
            target: target.to_vec(),
        }
    }

    pub(crate) fn view(&self) -> uniproxy_cache::RequestView<'_> {
        uniproxy_cache::RequestView {
            method: b"GET",
            scheme: &self.scheme,
            host: &self.host,
            target: &self.target,
            version_at_least_1_1: true,
            has_body: false,
            headers: &[],
        }
    }
}

pub(crate) fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// A cache hit (or 304) as HTTP/1.1 bytes, with `Age`.
fn cached_bytes(c: &uniproxy_cache::CachedResponse, close: bool) -> Vec<u8> {
    let reason = uniproxy_rules::eval::reason_phrase(c.status);
    let mut out = format!("HTTP/1.1 {} {}\r\n", c.status, if reason.is_empty() { "-" } else { reason }).into_bytes();
    for h in &c.headers {
        out.extend_from_slice(&h.name);
        out.extend_from_slice(b": ");
        out.extend_from_slice(&h.value);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(format!("age: {}\r\n", c.age).as_bytes());
    if let Some(b) = &c.body {
        out.extend_from_slice(format!("content-length: {}\r\n", b.len()).as_bytes());
    }
    if close {
        out.extend_from_slice(b"connection: close\r\n");
    }
    out.extend_from_slice(b"\r\n");
    if let Some(b) = &c.body {
        out.extend_from_slice(b);
    }
    out
}

/// Headers of a serialized HTTP/1 response head, for the cache.
type Fields = Vec<(Vec<u8>, Vec<u8>)>;

fn head_fields(head: &[u8]) -> Option<(u16, Fields)> {
    let mut hs = [Header::default(); 128];
    match parse_response(head, &uniproxy_h1::Limits { max_head_bytes: head.len().max(1), ..Default::default() }, &mut hs) {
        Ok(Status::Complete { value, .. }) => {
            Some((value.status, value.headers.iter().map(|h| (h.name.to_vec(), h.value.to_vec())).collect()))
        }
        _ => None,
    }
}

/// Responses being compressed right now in the process (each holds a few hundred KiB).
static ENCODERS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// A response being compressed: its encoder, the edited header list, and a slot in the
/// process-wide limit (`limits.max_compressions`), released on drop.
pub(crate) struct Coding {
    pub encoder: uniproxy_compress::Encoder,
    pub headers: Vec<(Vec<u8>, Vec<u8>)>,
}

impl Drop for Coding {
    fn drop(&mut self) {
        ENCODERS.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

/// Request facts compression needs at response time (captured only for routes that compress).
pub(crate) struct CompressReq {
    accept: Vec<Vec<u8>>,
    head: bool,
    http11: bool,
}

/// Decides whether to compress this response; `None` sends it as it is. Over the process
/// limit the response goes uncompressed rather than waiting or failing.
pub(crate) fn compression(
    w: &Worker,
    route: usize,
    req: Option<&CompressReq>,
    resp: &uniproxy_h1::Response<'_, '_>,
    body: BodyKind,
) -> Option<Coding> {
    use uniproxy_compress::{Header as CHeader, RequestHead, ResponseHead};
    let req = req?;
    let RouteRt::Proxy { compress: Some(policy), .. } = &w.svc.routes[route] else { return None };
    if matches!(body, BodyKind::None) {
        return None;
    }
    let rh: Vec<CHeader<'_>> = req.accept.iter().map(|v| CHeader::new(b"accept-encoding", v)).collect();
    let sh: Vec<CHeader<'_>> = resp.headers.iter().map(|h| CHeader::new(h.name, h.value)).collect();
    let algo = uniproxy_compress::negotiate(
        policy,
        &RequestHead { head: req.head, http11: req.http11, headers: &rh },
        &ResponseHead { status: resp.status, http11: resp.version == Version::Http11, headers: &sh },
    )?;
    let max = w.svc.opts.max_compressions as usize;
    if ENCODERS.fetch_add(1, std::sync::atomic::Ordering::AcqRel) >= max {
        ENCODERS.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
        return None;
    }
    let mut headers: Vec<(Vec<u8>, Vec<u8>)> = resp.headers.iter().map(|h| (h.name.to_vec(), h.value.to_vec())).collect();
    for e in uniproxy_compress::response_header_edits(algo, &sh) {
        use uniproxy_compress::HeaderEdit;
        match e {
            HeaderEdit::Remove(n) => headers.retain(|(h, _)| !h.eq_ignore_ascii_case(n.as_bytes())),
            HeaderEdit::Set(n, v) => {
                headers.retain(|(h, _)| !h.eq_ignore_ascii_case(n.as_bytes()));
                headers.push((n.to_ascii_lowercase().into_bytes(), v));
            }
            // Framing is ours to write (response_head); only Vary is appended.
            HeaderEdit::Append(n, _) if n.eq_ignore_ascii_case("transfer-encoding") => {}
            HeaderEdit::Append(n, v) => headers.push((n.to_ascii_lowercase().into_bytes(), v.as_bytes().to_vec())),
        }
    }
    let level = policy.level.map_or(algo.default_level(), |l| algo.clamp_level(l));
    Some(Coding { encoder: uniproxy_compress::Encoder::new(algo, level), headers })
}

/// What the `http_response` rules decided about a backend response.
pub(crate) enum RespRules {
    Unchanged,
    /// Status, reason and full header list as the rules left them (`None` = unchanged).
    Edited { status: Option<u16>, reason: Option<String>, headers: Option<Vec<(Vec<u8>, Vec<u8>)>> },
    /// A final action answered instead of the backend.
    Reply(uniproxy_rules::Reply),
}

/// Runs the route's then the site's `http_response` rules (HAProxy: backend, then frontend).
/// The backend connection that answered, as response rules see it (`bc_*`, `srv_*`, `ssl_bc_*`).
pub(crate) fn backend_view<'a>(server: &'a Upstream, lease: &Lease, reused: bool) -> crate::ctx::BackendView<'a> {
    let srv = lease.server();
    let (tls, alpn) = match server {
        Upstream::Tls(t) => (t.negotiated().map(crate::ctx::session_of), t.alpn()),
        Upstream::Plain(_) => (None, None),
    };
    crate::ctx::BackendView {
        conn: uniproxy_acl::ctx::BackConn {
            server_addr: srv.addr,
            local_addr: server.tcp().local_addr().ok(),
            server_id: lease.index() as i64 + 1,
            up: srv.is_up(),
            initial_weight: srv.initial_weight,
            weight: srv.weight(),
            reused,
            tls,
        },
        alpn,
    }
}

pub(crate) fn response_rules(
    w: &Worker,
    route: usize,
    snapshot: &Option<Box<ReqSnapshot>>,
    resp: &uniproxy_h1::Response<'_, '_>,
    backend: Option<crate::ctx::BackendView<'_>>,
) -> RespRules {
    let Some(snap) = snapshot else { return RespRules::Unchanged };
    let site = w.svc.router.site_of(uniproxy_route::RouteId::from_index(route)).index();
    let sets = [&w.svc.route_rules[route].1, &w.svc.site_rules[site].resp];
    let hs: Vec<Header<'_>> = snap.headers.iter().map(|(n, v)| Header { name: n, value: v }).collect();
    let req = uniproxy_h1::Request { method: method_from(&snap.method), target: &snap.target, version: snap.version, headers: &hs };
    let ctx = crate::ctx::ResCtx {
        req: crate::ctx::ReqCtx {
            conn: crate::ctx::ConnInfo {
                peer: snap.peer,
                local: snap.local,
                tls: snap.tls.as_ref(),
                alpn: snap.proto.alpn,
                client_cert: snap.proto.client_cert.as_deref(),
                session: snap.proto.session,
            },
            req: &req,
            auth: None,
            stick: None,
            h2: snap.proto.h2,
            counters: crate::ctx::Counters {
                thread: w.thread_index,
                pool: match &w.svc.routes[route] {
                    RouteRt::Proxy { pool, .. } => Some(pool),
                    RouteRt::Redirect { .. } => None,
                },
            },
        },
        status: resp.status,
        headers: resp.headers,
        backend,
    };
    let mut edits = uniproxy_rules::Edits::default();
    let mut scratch = uniproxy_acl::conv::Scratch::default();
    for set in sets {
        if set.is_empty() {
            continue;
        }
        if let uniproxy_rules::Verdict::Respond(r) = set.eval(&ctx, &mut scratch, &mut edits) {
            return RespRules::Reply(r);
        }
    }
    let (status, reason, headers) = (edits.status(), edits.reason().map(str::to_owned), edits.response_headers().map(<[_]>::to_vec));
    if status.is_none() && reason.is_none() && headers.is_none() {
        return RespRules::Unchanged;
    }
    RespRules::Edited { status, reason, headers }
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

async fn fail_head<C: AsyncStream>(client: &C, ex: &mut Exchange, e: HeadError) -> bool {
    match e {
        HeadError::Timeout { .. } => reply(client, ex, 504, "sH").await,
        _ => reply(client, ex, 502, "SH").await,
    }
    false
}
