//! The plan for a request that goes to a server: the head to send, how to choose the server,
//! and what the response will need to know about the request.

use std::borrow::Cow;
use std::rc::Rc;
use std::time::Duration;

use uniproxy_core::greeting::Unfinished;
use uniproxy_core::pace::Pace;
use uniproxy_core::pipe::Patience;
use uniproxy_core::lb::Stay;
use uniproxy_h1::{BodyKind, Header, Method, Request, Status, Version, connection_tokens, expects_continue, parse_request};
use uniproxy_route::RouteId;
use uniproxy_rules::{Edits, Packets, Priority, TimeoutKind};

use super::admission::host_without_port;
use super::purge::Purge;
use super::rules::Decided;
use super::{Deciding, header};
use crate::io::Idle;
use crate::exchange::{CompressReq, Recoded, for_server};
use crate::fastcgi::Asked;
use crate::fields::Room;
use crate::files::{Ask, Changes, Quick};
use crate::head::{self, Outgoing, method_bytes, own_response};
use crate::replace::Replace;
use crate::reply::{self, Halt, Over, OwnReply, ReqSnapshot, Shared};
use crate::service::{HttpService, ProxyRoute, RouteRt};
use crate::stick::Sticking;
use crate::txn::Txn;

/// A request on its way to a server.
pub(crate) struct Plan {
    pub route: usize,
    pub site: usize,
    /// The serialized request head.
    pub head: Vec<u8>,
    pub body: BodyKind,
    /// The largest body that may come (`max_body`).
    pub max_body: Option<u64>,
    /// What becomes of the body, if the server gets it in another coding.
    pub recoded: Option<Box<Recoded>>,
    /// The client sent HEAD: it gets no body.
    pub client_head: bool,
    /// The server is sent HEAD (a rule may change the method): it sends no body.
    pub server_head: bool,
    /// The method may be sent again when nothing tells whether the server acted on it (RFC
    /// 9110 9.2.2).
    pub idempotent: bool,
    /// The request is a POST: `postonly` cookies go only on its answer.
    pub post: bool,
    /// GET, HEAD, OPTIONS or TRACE.
    pub safe: bool,
    /// The server is asked with GET or HEAD.
    pub reads: bool,
    /// It carries credentials that the server takes for those of the connection (NTLM, Negotiate).
    pub proves_connection: bool,
    /// The client connection ends after the response.
    pub client_close: bool,
    /// The client waits for a `100 Continue` before its body.
    pub expect_continue: bool,
    pub upgrade: bool,
    /// What a protocol switch asked for, when `upgrade` is set.
    pub upgrade_info: Option<Box<Upgrade>>,
    /// The client knows of interim responses.
    pub interim: bool,
    /// It takes a body in chunks (RFC 9112 6.1: only who speaks HTTP/1.1 or later).
    pub chunks: bool,
    /// The 103 responses of `early-hint` rules, sent before the answer. Empty for most sites.
    pub early_hints: Vec<Vec<(Vec<u8>, Vec<u8>)>>,
    /// The answer tells the client of HTTP/3.
    pub alt_svc: bool,
    /// The `upgrade` is to WebSocket and nothing else.
    pub websocket: bool,
    /// What the request asks of the `files` of its route, before any server is asked.
    pub ask: Option<Ask>,
    /// What the application is told, on a route to FastCGI.
    pub fastcgi: Option<Rc<Asked>>,
    /// `TE: trailers`: the client takes trailers, and knows what to do with them.
    pub wants_trailers: bool,
    /// Hash of the request part that `balance uri`, `header:` and the like use.
    pub hash_key: Option<u64>,
    pub persistence: Persistence,
    /// What is kept of the request: its id, captures, tracked stick-table entries, variables.
    pub txn: Option<Rc<Txn>>,
    /// The route's `stick:` state for this request, when the route has stick rules.
    pub sticking: Option<Box<Sticking>>,
    /// A cache miss that may be stored once the response head is known.
    pub cache_ticket: Option<Box<uniproxy_cache::StoreTicket>>,
    /// The answer may be in the cache on the disk: it is looked for before any server is asked.
    pub stored: Option<Box<uniproxy_cache::Found>>,
    /// What the cache has to do with the request, as far as that is known. `None`: the site has none.
    pub cache: Option<uniproxy_cache::Status>,
    /// Others wait for the answer, if it may be stored.
    pub lead: Option<uniproxy_cache::Lead>,
    /// The server is asked whether an old answer is still good: a 304 is for us.
    pub renews: bool,
    /// It is asked for a piece of the answer: so is a 206.
    pub in_pieces: bool,
    /// An unsafe request to a cached site: forget this URL after a 2xx/3xx answer.
    pub cache_inval: Option<Box<Purge>>,
    /// Accept-Encoding and friends, kept only when the route compresses.
    pub compress: Option<Rc<CompressReq>>,
    /// What the includes in the answer need, if there may be any.
    pub ssi: Option<Rc<crate::ssi::Host>>,
    /// The request as forwarded, kept only when rules run on the response.
    pub snapshot: Option<Rc<ReqSnapshot>>,
    pub times: Times,
    /// What the rules want of the packets to the server.
    pub packets: Packets,
    /// The bandwidth limits of the request and its response.
    pub pace: Pace,
    /// The proxy asks by itself: a question of `forward_auth`, or a copy for a `mirror`.
    pub ours: bool,
    /// The request may be a repetition as long as this handshake is not over, and its server has to know. `None`: it is not
    /// one, or the client says by itself that it may be.
    pub early: Option<Rc<dyn Unfinished>>,
}

/// What a protocol switch asked for, kept only for requests that ask for one.
pub(crate) struct Upgrade {
    /// The offered protocols, joined.
    pub offers: Vec<u8>,
    /// The expected `Sec-WebSocket-Accept` when the client sent a `Sec-WebSocket-Key`.
    pub ws_accept: Option<String>,
}

/// The timeouts and retries of one request: those of its route, as the rules have changed them.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Times {
    pub connect: Duration,
    pub queue: Duration,
    /// The wait for the head of the response.
    pub request: Duration,
    /// The longest silence of the server, and of the client.
    pub idle: Duration,
    pub client: Duration,
    pub tunnel: Patience,
    pub retries: u32,
    /// An answer, or none, may be a reason to try again (`retry_on`); a connection that failed
    /// always may. `disable-l7-retry` turns it off.
    pub retry_answers: bool,
    /// Its place among those who wait for a server.
    pub priority: Priority,
}

impl Times {
    /// The wait for a place on a server.
    pub fn in_queue(&self) -> Stay {
        Stay { limit: self.queue, priority: self.priority }
    }

    /// While a response goes to the client.
    pub fn towards_client(&self) -> Idle<'static> {
        Idle::between(self.idle, self.client)
    }

    fn of(route: &ProxyRoute, edits: Option<&Edits>) -> Times {
        let own = Times {
            connect: route.connect,
            queue: route.queue,
            request: route.request,
            idle: route.idle,
            client: route.client,
            tunnel: route.tunnel,
            retries: route.retries,
            retry_answers: true,
            priority: Priority::default(),
        };
        let Some(e) = edits else { return own };
        // HAProxy has one timeout for both waits for the server.
        let server = e.timeout(TimeoutKind::Server);
        Times {
            connect: e.timeout(TimeoutKind::Connect).unwrap_or(own.connect),
            queue: e.timeout(TimeoutKind::Queue).unwrap_or(own.queue),
            request: server.unwrap_or(own.request),
            idle: server.unwrap_or(own.idle),
            client: e.timeout(TimeoutKind::Client).unwrap_or(own.client),
            tunnel: e.timeout(TimeoutKind::Tunnel).map_or(own.tunnel, |both| own.tunnel.with(both)),
            retries: e.retries().unwrap_or(own.retries),
            retry_answers: !e.l7_retry_off(),
            priority: e.priority().unwrap_or_default(),
        }
    }
}

/// What ties a request to a particular server.
#[derive(Default)]
pub(crate) struct Persistence {
    /// `use_server` chose the server with this number.
    pub server: Option<u64>,
    /// `option persist` or `force_persist`: the cookie's server is used even when it is down.
    pub forced: bool,
    /// A `force_persist` condition holds: as in HAProxy, no retry leaves the cookie's server.
    pub force_persist: bool,
    /// `ignore_persist`: no cookie is read, rewritten or set for this request.
    pub ignored: bool,
    /// The client's valid persistence cookie.
    pub cookie: Option<crate::persist::Req>,
    /// HAProxy's letter for it in the log; 0: this route has none.
    pub cookie_letter: u8,
}

pub(super) fn make(d: &Deciding<'_>, mut decided: Decided) -> Result<Plan, Halt> {
    let route = decided.route;
    let mut persistence = std::mem::take(&mut decided.persistence);
    let sticking = decided.sticking.take().map(Box::new);
    let proxy = match &d.w.svc.routes[route] {
        RouteRt::Proxy(p) => p,
        RouteRt::Redirect { to, code } => {
            return Err(d.answer(Some(route), own_response(*code, &[("location", to)], d.close), d.close));
        }
        // (These have been followed and answered when the route was chosen.)
        RouteRt::Use(_) | RouteRt::Stats(_) => return Err(d.error(Some(route), 500)),
    };
    let received = &d.parts.req;
    if received.method == Method::Connect {
        return Err(d.error(Some(route), 501)); // forward proxying is not a reverse proxy's job
    }
    if d.quick && proxy.replace.is_none() && proxy.ssi.is_none() && let Some(file) = quick(d, &decided, proxy) {
        return Err(Halt::Over(Over::File(file)));
    }
    let fastcgi = decided.fastcgi.take().map(Rc::new);
    let headers = decided.headers(received);
    let edits = decided.edits.as_ref();
    let method = edits.and_then(|e| e.method()).map_or(received.method, head::method_from);
    let wants_upgrade = fastcgi.is_none() && received.version == Version::Http11 && d.seen.connection.upgrade && connection_tokens(&headers).upgrade;
    let offers = if wants_upgrade { offers(&headers) } else { Vec::new() };
    // A protocol switch is a bodiless GET (RFC 6455 4.1); anything else would let body bytes
    // be read as the new protocol's data after the 101.
    if !offers.is_empty() && (received.method != Method::Get || d.body != BodyKind::None) {
        return Err(d.error(Some(route), 400));
    }
    let upgrade = !offers.is_empty() && method == Method::Get;
    let websocket = upgrade && offers.eq_ignore_ascii_case(b"websocket");
    let ws_accept = if upgrade && protocols(&offers).any(|p| p.eq_ignore_ascii_case(b"websocket")) {
        websocket_accept(&headers).map_err(|()| d.error(Some(route), 400))?
    } else {
        None
    };

    if let Some(cookie) = &proxy.cookie {
        let (found, letter) = cookie.request_cookie(&headers, unix_now32());
        let other = persistence.ignored || persistence.server.is_some();
        persistence.cookie_letter = if other && matches!(letter, b'V' | b'I') { b'U' } else { letter };
        persistence.cookie = found.filter(|_| !persistence.ignored);
    }
    let cookie = proxy.cookie.as_deref().filter(|_| !persistence.ignored);
    let rewrites = cookie.map(|c| c.request_rewrites(&headers)).unwrap_or_default();
    let headers: Cow<'_, [Header<'_>]> = match rewrites.is_empty() {
        true => headers,
        false => Cow::Owned(crate::persist::apply_rewrites(&headers, &rewrites)),
    };
    let req = Request {
        method,
        target: edits.and_then(|e| e.uri()).unwrap_or(received.target),
        version: received.version,
        headers: &headers,
    };
    // A rule may have replaced Host; otherwise the authority of the target counts.
    let host = match edits.and_then(|e| e.request_headers()) {
        Some(_) => header(&headers, b"host").unwrap_or(d.target.host),
        None => d.target.host,
    };
    let pace = edits.map(|e| Pace::of(e.bandwidth())).unwrap_or_default();
    // The rules have seen the body as the client sends it. What the server gets may be another one.
    let max_body = if d.body == BodyKind::None { None } else { d.w.svc.body_most.most(d.site.index(), Some(route)) };
    let onward = for_server(&d.w.svc, proxy, &req, d.body, max_body).map_err(|()| d.error(Some(route), 415))?;
    let sent_body = if onward.body.is_some() { BodyKind::Chunked } else { d.body };
    let files = proxy.files.as_deref();
    // (A file that is compressed already has no text to replace.)
    let is_read = proxy.replace.is_some() || proxy.ssi.is_some();
    let plain = is_read.then(|| headers.iter().filter(|h| !h.name.eq_ignore_ascii_case(b"accept-encoding")).copied().collect::<Vec<_>>());
    let asked = Request { headers: plain.as_deref().unwrap_or(req.headers), ..req };
    let ask = files.filter(|f| f.alone || !upgrade).and_then(|f| {
        let unsigned = d.w.svc.signed.of(d.site.index(), route).find_map(|links| links.out_of_path(&d.target.origin));
        f.ask((&d.w.shelf, route, Changes::of(proxy)), &asked, (&d.target.origin, unsigned.as_deref()), received.method == Method::Head, d.body)
    });
    // Nothing is asked of a server: there is none.
    let alone = files.is_some_and(|f| f.alone);
    let choice = Choice { route, server: persistence.server, fastcgi: fastcgi.as_deref() };
    let cached = match if upgrade || alone { Ok(Cached::default()) } else { cache(d, &req, host, choice, edits) } {
        Ok(cached) => cached,
        Err((head, shared)) => return Err(Halt::Over(Over::Reply(OwnReply { shared: shared.map(Shared::Cached), cached: true, pace, ..OwnReply::of(head, d.close) }))),
    };
    Ok(Plan {
        route,
        site: d.site.index(),
        head: if alone { Vec::new() } else { request_head(d, route, &Request { headers: onward.headers.as_deref().unwrap_or(req.headers), ..req }, (host, sent_body), upgrade, edits) },
        body: d.body,
        max_body,
        recoded: onward.body,
        client_head: received.method == Method::Head,
        server_head: req.method == Method::Head,
        idempotent: matches!(req.method, Method::Get | Method::Head | Method::Options | Method::Trace | Method::Put | Method::Delete),
        post: req.method == Method::Post,
        safe: matches!(req.method, Method::Get | Method::Head | Method::Options | Method::Trace),
        reads: matches!(req.method, Method::Get | Method::Head),
        // (A rule may have written them.)
        proves_connection: d.seen.proves_connection || edits.is_some_and(|e| head::CREDENTIALS.iter().any(|name| e.wrote(name)) && head::signs_in(&headers)),
        client_close: d.close,
        expect_continue: d.seen.has_expect && !d.sent_continue && received.version == Version::Http11 && expects_continue(received.headers),
        upgrade,
        websocket,
        upgrade_info: upgrade.then(|| Box::new(Upgrade { offers, ws_accept })),
        interim: received.version != Version::Http10,
        chunks: received.version != Version::Http10,
        early_hints: hints_for(edits, received.version != Version::Http10),
        ask,
        fastcgi,
        wants_trailers: d.seen.has_te && header(received.headers, b"te").is_some_and(names_trailers),
        hash_key: proxy.hash_by.as_ref().and_then(|h| h.key(req.target, req.headers)),
        persistence,
        txn: d.parts.txn.clone(),
        sticking,
        alt_svc: d.w.svc.alternative(d.conn, d.site.index()).is_some(),
        cache_ticket: cached.ticket,
        stored: cached.stored,
        cache: cached.status,
        lead: None,
        renews: false,
        in_pieces: false,
        cache_inval: cached.inval,
        ssi: proxy.ssi.as_deref().map(|ssi| ssi.host(d.conn, (received, &d.target.origin), (&req, host), d.inner)),
        compress: proxy.compress.is_some().then(|| Rc::new(CompressReq::of(&req))),
        snapshot: (rules_on_response(d, route) || proxy.pool.introduces() || proxy.replace.as_deref().is_some_and(Replace::asks)).then(|| Rc::new(ReqSnapshot::of(&req, d.conn, &d.parts))),
        times: Times::of(proxy, edits),
        packets: edits.map(Edits::to_server).unwrap_or_default(),
        pace,
        ours: false,
        early: d.conn.pending().filter(|_| header(&headers, crate::early::FIELD).is_none()).cloned(),
    })
}

impl Plan {
    /// The plan for a question of the proxy itself to the servers of `route`: a GET with this `head`. They are asked as
    /// the requests of that route are, whatever site the question is about. `None`: the route has no servers.
    pub(crate) fn of_question(svc: &HttpService, route: usize, head: Vec<u8>, proves_connection: bool) -> Option<Plan> {
        let proxy = svc.routes[route].proxy()?;
        let hash_key = proxy.hash_by.as_ref().and_then(|by| {
            let (mut fields, limits) = Room::for_own(&head);
            let Ok(Status::Complete { value: req, .. }) = parse_request(&head, &limits, fields.get()) else { return None };
            by.key(req.target, req.headers)
        });
        Some(Plan {
            route,
            site: svc.router.site_of(RouteId::from_index(route)).index(),
            head,
            body: BodyKind::None,
            max_body: None,
            recoded: None,
            client_head: false,
            server_head: false,
            idempotent: true,
            post: false,
            safe: true,
            reads: false,
            proves_connection,
            client_close: false,
            expect_continue: false,
            upgrade: false,
            upgrade_info: None,
            interim: false,
            chunks: true,
            early_hints: Vec::new(),
            alt_svc: false,
            websocket: false,
            ask: None,
            fastcgi: None,
            wants_trailers: false,
            hash_key,
            // The cookie of that route is for its own clients.
            persistence: Persistence { ignored: true, ..Persistence::default() },
            txn: None,
            sticking: None,
            cache_ticket: None,
            stored: None,
            cache: None,
            lead: None,
            renews: false,
            in_pieces: false,
            cache_inval: None,
            compress: None,
            ssi: None,
            snapshot: None,
            times: Times::of(proxy, None),
            packets: Packets::default(),
            pace: Pace::default(),
            ours: true,
            early: None,
        })
    }
}

/// The 103 responses that the rules ask for, when the client knows of interim responses.
fn hints_for(edits: Option<&Edits>, interim: bool) -> Vec<Vec<(Vec<u8>, Vec<u8>)>> {
    match edits {
        Some(e) if interim => e.early_hints().to_vec(),
        _ => Vec::new(),
    }
}

/// Whether a `TE` value lists `trailers`.
fn names_trailers(te: &[u8]) -> bool {
    te.split(|&b| b == b',').any(|p| p.trim_ascii().eq_ignore_ascii_case(b"trailers"))
}

/// The protocols that the `Upgrade` fields offer, in one list. Empty if any entry is malformed
/// or names HTTP/2: a client that got a server to take HTTP/2 up would talk to it inside of a
/// tunnel that no rule looks into. The offer is ignored then, as RFC 9110 7.8 allows, and the
/// request goes on as HTTP/1.1.
fn offers(headers: &[Header<'_>]) -> Vec<u8> {
    let values = headers.iter().filter(|h| h.name.eq_ignore_ascii_case(b"upgrade")).map(|h| h.value);
    let all: Vec<&[u8]> = values.flat_map(protocols).collect();
    if all.iter().any(|p| !valid_protocol(p) || is_h2(p)) { Vec::new() } else { all.join(&b", "[..]) }
}

/// The protocols in the value of an `Upgrade` field.
fn protocols(value: &[u8]) -> impl Iterator<Item = &[u8]> {
    value.split(|&b| b == b',').map(<[u8]>::trim_ascii).filter(|p| !p.is_empty())
}

/// `protocol = token [ "/" token ]` (RFC 9110 7.8).
fn valid_protocol(protocol: &[u8]) -> bool {
    let is_tchar = |b: &u8| {
        b.is_ascii_alphanumeric()
            || matches!(b, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~')
    };
    let mut parts = protocol.split(|&b| b == b'/');
    let Some(name) = parts.next() else { return false };
    if name.is_empty() || !name.iter().all(is_tchar) {
        return false;
    }
    match (parts.next(), parts.next()) {
        (None, _) => true,
        (Some(ver), None) => !ver.is_empty() && ver.iter().all(is_tchar),
        (Some(_), Some(_)) => false,
    }
}

fn is_h2(protocol: &[u8]) -> bool {
    let name = protocol.split(|&b| b == b'/').next().unwrap_or(b"").trim_ascii();
    name.eq_ignore_ascii_case(b"h2c") || name.eq_ignore_ascii_case(b"h2")
}

/// The expected `Sec-WebSocket-Accept` for a single valid `Sec-WebSocket-Key`, `None` when no key
/// was sent, and `Err(())` when the key is repeated or not valid text.
fn websocket_accept(headers: &[Header<'_>]) -> Result<Option<String>, ()> {
    let mut keys = headers.iter().filter(|h| h.name.eq_ignore_ascii_case(b"sec-websocket-key")).map(|h| h.value.trim_ascii());
    let Some(key) = keys.next() else { return Ok(None) };
    if keys.next().is_some() || key.is_empty() {
        return Err(());
    }
    let key = std::str::from_utf8(key).map_err(|_| ())?;
    Ok(Some(crate::websocket::accept_of(key)))
}

/// Whether a 101 with these fields takes up one of `asked.offers`, as RFC 9110 7.8 demands of it,
/// and proves the client's WebSocket key when one was sent (RFC 6455 4.2.2).
pub(crate) fn takes_up(asked: &Upgrade, answer: &[Header<'_>]) -> bool {
    let mut taken = answer.iter().filter(|h| h.name.eq_ignore_ascii_case(b"upgrade")).flat_map(|h| protocols(h.value)).peekable();
    if !connection_tokens(answer).upgrade || taken.peek().is_none() {
        return false;
    }
    let mut is_ws = false;
    for t in taken {
        if !valid_protocol(t) || is_h2(t) || !protocols(&asked.offers).any(|o| o.eq_ignore_ascii_case(t)) {
            return false;
        }
        is_ws |= t.eq_ignore_ascii_case(b"websocket");
    }
    match (is_ws, asked.ws_accept.as_deref()) {
        (true, Some(expected)) => {
            let mut accepts = answer.iter().filter(|h| h.name.eq_ignore_ascii_case(b"sec-websocket-accept")).map(|h| h.value.trim_ascii());
            accepts.next() == Some(expected.as_bytes()) && accepts.next().is_none()
        }
        _ => true,
    }
}

/// The file that `d` asks for, if it is at hand and nothing is to be done but to send it.
fn quick(d: &Deciding<'_>, decided: &Decided, proxy: &ProxyRoute) -> Option<Quick> {
    let (route, req) = (decided.route, &d.parts.req);
    let files = proxy.files.as_deref().filter(|f| f.alone)?;
    let plain = req.method == Method::Get && d.body == BodyKind::None && !d.seen.connection.upgrade;
    let untouched = decided.edits.is_none() && decided.sticking.is_none() && d.parts.txn.is_none();
    if !plain || !untouched || proxy.compress.is_some() || rules_on_response(d, route) {
        return None;
    }
    match files.ask((&d.w.shelf, route, Changes::default()), req, (&d.target.origin, None), false, d.body)? {
        Ask::Here(entry, None) if entry.is_in_memory() => Some(Quick { entry, route, close: d.close, idle: Times::of(proxy, None).towards_client() }),
        _ => None,
    }
}

/// Whether any rule runs on the response (and so needs the request).
fn rules_on_response(d: &Deciding<'_>, route: usize) -> bool {
    let svc = &d.w.svc;
    let site = &svc.site_rules[d.site.index()];
    !svc.route_rules[route].1.is_empty()
        || !svc.route_on_server[route].is_empty()
        || !site.resp.is_empty()
        || !site.on_response.is_empty()
        || !site.on_server.is_empty()
        || !svc.route_after[route].is_empty()
        || !site.after.is_empty()
        || svc.route_sticks[route].as_deref().is_some_and(|s| s.stores_response)
}

/// The head for the server: the request, the route's `headers`, and the site's own fields.
fn request_head(d: &Deciding<'_>, route: usize, req: &Request<'_, '_>, (host, body): (&[u8], BodyKind), upgrade: bool, edits: Option<&Edits>) -> Vec<u8> {
    let svc = &d.w.svc;
    let rules = &svc.router.route_config(RouteId::from_index(route)).headers;
    let ext = &svc.site_ext[d.site.index()];
    let mut extra = crate::site_opts::server_headers(&ext.options, d.conn, host);
    if let (Some(u), Some(id)) = (&ext.unique_id, d.parts.txn.as_ref().and_then(|t| t.id()))
        && let Some(h) = &u.header
        && !head::is_framing_or_hop(h.as_bytes())
        && !h.eq_ignore_ascii_case("host")
    {
        extra.push((h.clone(), String::from_utf8_lossy(id).into_owned()));
    }
    let send_name = ext
        .options
        .send_name_header
        .as_deref()
        .filter(|h| !head::is_framing_or_hop(h.as_bytes()) && !h.eq_ignore_ascii_case("host"));
    let collides = |n: &str| send_name.is_some_and(|s| n.eq_ignore_ascii_case(s));
    // Copied only when the site adds something or overrides a route header with `send_name_header`.
    let set: Cow<'_, [(String, String)]> = if extra.is_empty() && !rules.set.iter().any(|(n, _)| collides(n)) {
        Cow::Borrowed(&rules.set)
    } else {
        Cow::Owned(rules.set.iter().cloned().chain(extra).filter(|(n, _)| !collides(n)).collect())
    };
    // These we write ourselves: what a client says there is not for the server.
    let mark = svc.routes[route].proxy().filter(|p| p.mirror.is_some() || p.takes_copies).map(|_| crate::mirror::MARK);
    let remove: Cow<'_, [String]> = match (send_name, mark) {
        (None, None) => Cow::Borrowed(&rules.remove),
        ours => Cow::Owned(rules.remove.iter().map(String::as_str).chain(ours.0).chain(ours.1).map(str::to_owned).collect()),
    };
    let trace = d.parts.txn.as_deref().and_then(|t| t.trace.as_deref());
    let mut out = Vec::with_capacity(512);
    let how = Outgoing {
        client: d.conn,
        retraced: svc.tracing.as_ref().zip(trace).is_some_and(|(tracer, t)| t.takes_part(tracer, Some(route))),
        host,
        body,
        upgrade,
        strip_expect: d.sent_continue,
        edits,
        set: &set,
        remove: &remove,
    };
    head::request_head(req, &how, &mut out);
    head::adjust_case(&mut out, &ext.options.h1_case_server);
    out
}

/// The head of an answer from the cache, and its body, which the cache keeps as well.
type FromCache = (Vec<u8>, Option<Rc<[u8]>>);

/// What the cache has to do with a request that it does not answer at once.
#[derive(Default)]
struct Cached {
    ticket: Option<Box<uniproxy_cache::StoreTicket>>,
    stored: Option<Box<uniproxy_cache::Found>>,
    inval: Option<Box<Purge>>,
    status: Option<uniproxy_cache::Status>,
}

/// Who is asked.
#[derive(Clone, Copy)]
struct Choice<'a> {
    route: usize,
    /// The number of the server that `use_server` has chosen.
    server: Option<u64>,
    fastcgi: Option<&'a Asked>,
}

impl Choice<'_> {
    /// Writes down which server it is, where a rule has chosen one, and what it is told of the address beside the fields
    /// of the request.
    fn tell(&self, d: &Deciding<'_>, asked: &[u8], to: &mut Vec<u8>) {
        let servers = || d.w.svc.routes[self.route].proxy().map(|p| p.pool.servers());
        if let Some(number) = self.server
            && let Some(server) = servers().and_then(|all| all.iter().find(|s| s.number() == number).cloned())
        {
            to.extend_from_slice(b"\nserver ");
            to.extend_from_slice(server.name().as_bytes());
        }
        if let Some(asked) = self.fastcgi {
            asked.tell_address(to);
        }
        crate::site_opts::tell_address(&d.w.svc.site_ext[d.site.index()].options, d.conn, asked, to);
    }
}

/// The site's response cache: a hit answers the request (`Err` is the response), unless it is on the
/// disk; a miss gives the ticket to store the answer; an unsafe method names the entry to forget.
fn cache(d: &Deciding<'_>, req: &Request<'_, '_>, asked: &[u8], choice: Choice<'_>, edits: Option<&Edits>) -> Result<Cached, FromCache> {
    use uniproxy_cache::{Lookup, RequestView, Status};
    let Some(cache) = d.w.caches[d.site.index()].as_ref() else { return Ok(Cached::default()) };
    let bypass = Cached { status: Some(Status::Bypass), ..Cached::default() };
    // A rule has made a HEAD of a GET or the other way round: what the server says is not what the
    // client gets.
    if (d.parts.req.method == Method::Head) != (req.method == Method::Head) {
        return Ok(bypass);
    }
    let route = choice.route;
    let route_rules = &d.w.svc.router.route_config(RouteId::from_index(route)).headers;
    let host = route_rules
        .set
        .iter()
        .rev()
        .find(|(n, _)| n.eq_ignore_ascii_case("host"))
        .map_or(asked, |(_, v)| v.as_bytes());
    let mut nominated: Vec<&[u8]> = req
        .headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case(b"connection"))
        .flat_map(|h| h.value.split(|&b| b == b','))
        .map(|t| t.trim_ascii())
        .filter(|t| !t.is_empty())
        .collect();
    nominated.sort_by(|a, b| cmp_ascii_ci(a, b));
    let listed = |name: &[u8]| !nominated.is_empty() && nominated.binary_search_by(|t| cmp_ascii_ci(t, name)).is_ok();
    let ruled = |name: &[u8]| edits.is_some_and(|e| e.wrote(name));
    // Build the cache view from the fields that actually reach the server: hop-by-hop fields,
    // fields nominated in Connection (unless set by a rule), and route-removed/replaced fields
    // are dropped just as in `head::request_head` so they cannot poison Vary variants.
    let mut headers: Vec<(&[u8], &[u8])> = req
        .headers
        .iter()
        .filter(|h| {
            !uniproxy_h1::is_hop_by_hop(h.name)
                && !(listed(h.name) && !ruled(h.name))
                && !route_rules.remove.iter().any(|r| h.name.eq_ignore_ascii_case(r.as_bytes()))
                && !route_rules.set.iter().any(|(n, _)| h.name.eq_ignore_ascii_case(n.as_bytes()))
        })
        .map(|h| (h.name, h.value))
        .collect();
    for (n, v) in &route_rules.set {
        if !head::is_framing_or_hop(n.as_bytes()) {
            headers.push((n.as_bytes(), v.as_bytes()));
        }
    }
    // What is behind a login is for one user, whatever the login goes by: as with `Authorization`.
    if d.w.svc.forward_auth.of(d.site.index(), route).next().is_some() || choice.fastcgi.is_some_and(Asked::names_user) {
        headers.push((b"authorization", b""));
    }
    let address = Address { host, forwarded: forwarded_host(d, asked, ruled(b"x-forwarded-host")), is_ruled: &ruled };
    let key = CacheKey::of(d.conn, &address, req.target, &headers, d.w.svc.route_marks[route].bytes(), |to| choice.tell(d, asked, to));
    let view = RequestView {
        method: method_bytes(&req.method),
        scheme: &key.scheme,
        host: &key.host,
        target: &key.target,
        scope: &key.scope,
        version_at_least_1_1: req.version == Version::Http11,
        has_body: !matches!(d.body, BodyKind::None | BodyKind::Length(0)),
        headers: &headers,
    };
    match cache.lookup(&view, unix_now()) {
        // The copy is from before `http-after-response`, which runs on it now as on any response.
        Lookup::Hit(c) | Lookup::NotModified(c) => {
            let alt = d.w.svc.alternative(d.conn, d.site.index());
            let (head, body) = reply::cached_head(&c, alt, d.close);
            let mut ctx = d.parts.ctx();
            ctx.place.route = Some(route);
            let mut ex = crate::exchange::Exchange::new(0);
            ex.answered(&head);
            (ex.cached, ex.cache) = (true, Some(Status::Hit));
            if let Some(b) = &body {
                ex.bytes_out.set(ex.bytes_out.get() + b.len() as u64);
            }
            Err(reply::after_response_with_body(&ctx, &ex, head, body, d.close))
        }
        Lookup::Miss(t) => Ok(Cached { status: Some(t.status()), ticket: Some(t), ..Cached::default() }),
        Lookup::OnDisk(found) => Ok(Cached { stored: Some(found), status: Some(Status::Miss), ..Cached::default() }),
        Lookup::Bypass => {
            let safe = matches!(req.method, Method::Get | Method::Head | Method::Options | Method::Trace);
            let before = d.conn.via.as_ref().and_then(|v| v.host.as_deref()).unwrap_or(asked);
            Ok(Cached { inval: (!safe).then(|| Box::new(Purge::of(key, [host, asked, d.target.host, before]))), ..bypass })
        }
    }
}

/// The primary cache key. A change is of the resource: scheme, lowercased host without port, target.
/// An answer is for the scope as well: what else the server is told of the address and the method, for
/// it may make links of it, and the route, which says what server that is.
pub(crate) struct CacheKey {
    pub scheme: Vec<u8>,
    /// The one that the server is asked for.
    pub host: Vec<u8>,
    pub target: Vec<u8>,
    pub scope: Vec<u8>,
}

/// The names of the address as the server is told them.
struct Address<'a> {
    host: &'a [u8],
    /// `X-Forwarded-Host`. `None`: a rule has written it, or has taken it away.
    forwarded: Option<&'a [u8]>,
    is_ruled: &'a dyn Fn(&[u8]) -> bool,
}

/// `X-Forwarded-Host` as `head::request_head` writes it.
fn forwarded_host<'a>(d: &'a Deciding<'_>, asked: &'a [u8], is_ruled: bool) -> Option<&'a [u8]> {
    (!is_ruled).then(|| d.conn.via.as_ref().and_then(|v| v.host.as_deref()).unwrap_or(asked))
}

fn cmp_ascii_ci(a: &[u8], b: &[u8]) -> std::cmp::Ordering {
    a.iter().map(u8::to_ascii_lowercase).cmp(b.iter().map(u8::to_ascii_lowercase))
}

impl CacheKey {
    fn of(conn: &crate::client_conn::ClientConn, address: &Address<'_>, target: &[u8], headers: &[(&[u8], &[u8])], route: &[u8], tell: impl FnOnce(&mut Vec<u8>)) -> CacheKey {
        /// Many a framework takes these for the address or for the method, and does not say so in
        /// `Vary`. A client can send them.
        const TOLD: [&[u8]; 15] = [
            b"front-end-https", b"x-forwarded-port", b"x-forwarded-prefix", b"x-forwarded-protocol",
            b"x-forwarded-scheme", b"x-forwarded-server", b"x-forwarded-ssl", b"x-forwarded-uri",
            b"x-host", b"x-http-method", b"x-http-method-override", b"x-original-host",
            b"x-original-url", b"x-rewrite-url", b"x-url-scheme",
        ];
        /// What a client says there goes no further, but what a rule has written does.
        const OURS: [&[u8]; 2] = [b"x-forwarded-host", b"x-forwarded-proto"];
        let &Address { host, forwarded, is_ruled } = address;
        // (No space is in a host, and no line end in a field.)
        let forwarded = match forwarded {
            Some(name) if name.eq_ignore_ascii_case(host) => b"",
            Some(name) => name,
            None => b" ",
        };
        let mut scope = Vec::with_capacity(route.len() + host.len() + forwarded.len() + 64);
        scope.extend_from_slice(route);
        let names = scope.len();
        scope.extend_from_slice(host);
        scope.push(b' ');
        scope.extend_from_slice(forwarded);
        scope[names..].make_ascii_lowercase();
        tell(&mut scope);
        let is_told = |name: &[u8]| TOLD.iter().any(|t| name.eq_ignore_ascii_case(t)) || (OURS.iter().any(|t| name.eq_ignore_ascii_case(t)) && is_ruled(name));
        for &(name, value) in headers.iter().filter(|(name, _)| is_told(name)) {
            scope.extend_from_slice(&[b"\n", &*name.to_ascii_lowercase(), b":", value].concat());
        }
        CacheKey {
            scheme: if conn.https() { b"https".to_vec() } else { b"http".to_vec() },
            host: host_without_port(host).to_ascii_lowercase(),
            target: head::split_target(target).1.into_owned(),
            scope,
        }
    }
}

pub(crate) fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Seconds since the epoch as cookie dates hold them.
pub(crate) fn unix_now32() -> u32 {
    u32::try_from(unix_now()).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::rc::Rc;
    use std::sync::Arc;

    use uniproxy_core::front_rules::Guest;
    use uniproxy_core::greeting::Ends;
    use uniproxy_core::sessions::Session;
    use uniproxy_h1::{BodyKind, Header, Method, Request, Version};
    use uniproxy_rt as rt;

    use crate::client_conn::{ClientConn, Speaks};
    use crate::decide::{Memo, decide};
    use crate::reply::{Halt, Over, Shared};
    use crate::timeline::Arrival;
    use crate::{HttpOptions, HttpService, Worker};

    fn cached(body: Option<Shared>) -> Rc<[u8]> {
        match body {
            Some(Shared::Cached(body)) => body,
            _ => panic!("no shared cached body"),
        }
    }

    #[test]
    fn http2_cache_hits_share_body_rc_instead_of_copying_per_stream() {
        rt::block_on(async {
            let yaml = "\
sites:
  a.test:
    cache:
      size: 16m
      max_object: 8m
    to: [\"127.0.0.1:1\"]
";
            let config = uniproxy_config::from_yaml(yaml, "test.yaml").unwrap();
            let address = |_: &uniproxy_config::model::Address| Ok(SocketAddr::from(([127, 0, 0, 1], 1)));
            let svc = Arc::new(HttpService::build(&config, HttpOptions::default(), address).unwrap());
            let worker = Rc::new(Worker::new(svc, 0, None));
            let peer: SocketAddr = ([127, 0, 0, 1], 50000).into();
            let local: SocketAddr = ([127, 0, 0, 1], 443).into();
            let guest = Guest::new(Ends { client: peer.into(), local: Some(local.into()) }, None);
            let mut conn = ClientConn::of(crate::FrontId::HTTP, guest, rt::now(), Session::unlisted(peer.into()));
            conn.speaks = Speaks::Http2;
            let conn = Rc::new(conn);

            let headers = [Header { name: b"host", value: b"a.test" }];
            let req = Request { method: Method::Get, target: b"/big", version: Version::Http11, headers: &headers };

            // First request misses and produces a cache StoreTicket; populate it with a 4 MiB object.
            let mut memo = Memo::new(Arrival::now());
            let Ok(mut plan) = decide(&worker, &conn, &req, BodyKind::None, &mut memo) else {
                panic!("expected cache miss plan");
            };
            let ticket = plan.cache_ticket.take().expect("cache miss ticket");
            let big = vec![b'Z'; 4 * 1024 * 1024];
            let cl = big.len().to_string();
            let resp_headers: [(&[u8], &[u8]); 2] = [(b"cache-control", b"public, max-age=60"), (b"content-length", cl.as_bytes())];
            let mut writer = ticket
                .accept_head(&uniproxy_cache::ResponseView { status: 200, headers: &resp_headers }, super::unix_now())
                .expect("cacheable");
            assert!(writer.body(&big));
            assert!(writer.finish(super::unix_now()));

            // Now 100 concurrent H2 streams hit the cached object; none may copy the 4 MiB body into OwnReply::bytes.
            let mut held = Vec::with_capacity(100);
            for _ in 0..100 {
                let mut memo = Memo::new(Arrival::now());
                let Err(Halt::Over(Over::Reply(own))) = decide(&worker, &conn, &req, BodyKind::None, &mut memo) else {
                    panic!("expected cache hit");
                };
                assert!(own.cached);
                assert!(own.bytes.len() < 1024, "cached body was copied into OwnReply::bytes ({} bytes)", own.bytes.len());
                let body = cached(own.shared);
                assert_eq!(body.len(), big.len());
                held.push((own.bytes, body));
            }
            let first = &held[0].1;
            assert!(held.iter().all(|(_, b)| Rc::ptr_eq(first, b)), "all streams must share one Rc allocation");
            assert!(Rc::strong_count(first) >= 101, "expected >= 101 refs (100 streams + cache), got {}", Rc::strong_count(first));
        });
    }

    #[test]
    fn http2_cache_hit_with_after_response_rules_keeps_shared_body() {
        rt::block_on(async {
            let yaml = "\
sites:
  a.test:
    cache:
      size: 16m
      max_object: 8m
    http_after_response:
      - \"add-header x-after yes\"
    to: [\"127.0.0.1:1\"]
";
            let config = uniproxy_config::from_yaml(yaml, "test.yaml").unwrap();
            let address = |_: &uniproxy_config::model::Address| Ok(SocketAddr::from(([127, 0, 0, 1], 1)));
            let svc = Arc::new(HttpService::build(&config, HttpOptions::default(), address).unwrap());
            let worker = Rc::new(Worker::new(svc, 0, None));
            let peer: SocketAddr = ([127, 0, 0, 1], 50001).into();
            let local: SocketAddr = ([127, 0, 0, 1], 443).into();
            let guest = Guest::new(Ends { client: peer.into(), local: Some(local.into()) }, None);
            let mut conn = ClientConn::of(crate::FrontId::HTTP, guest, rt::now(), Session::unlisted(peer.into()));
            conn.speaks = Speaks::Http2;
            let conn = Rc::new(conn);

            let headers = [Header { name: b"host", value: b"a.test" }];
            let req = Request { method: Method::Get, target: b"/big", version: Version::Http11, headers: &headers };
            let mut memo = Memo::new(Arrival::now());
            let Ok(mut plan) = decide(&worker, &conn, &req, BodyKind::None, &mut memo) else { panic!() };
            let ticket = plan.cache_ticket.take().unwrap();
            let big = vec![b'A'; 2 * 1024 * 1024];
            let cl = big.len().to_string();
            let resp_headers: [(&[u8], &[u8]); 2] = [(b"cache-control", b"public, max-age=60"), (b"content-length", cl.as_bytes())];
            let mut writer = ticket
                .accept_head(&uniproxy_cache::ResponseView { status: 200, headers: &resp_headers }, super::unix_now())
                .unwrap();
            assert!(writer.body(&big));
            assert!(writer.finish(super::unix_now()));

            let mut memo = Memo::new(Arrival::now());
            let Err(Halt::Over(Over::Reply(own))) = decide(&worker, &conn, &req, BodyKind::None, &mut memo) else {
                panic!("expected cache hit");
            };
            let body = cached(own.shared);
            let head_text = String::from_utf8_lossy(&own.bytes);
            assert!(own.bytes.len() < 1024, "body must not be copied by after-response");
            assert!(head_text.contains("x-after: yes\r\n"), "{head_text}");
            assert!(head_text.contains(&format!("content-length: {}\r\n", big.len())), "{head_text}");
            assert_eq!(body.len(), big.len());
        });
    }

    #[test]
    fn connection_nominated_origin_cannot_poison_vary_cache_variant() {
        rt::block_on(async {
            let yaml = "\
sites:
  a.test:
    cache:
      size: 4m
      max_object: 1m
      vary: true
    http_request:
      - \"set-header connection origin if { hdr(x-strip) -m str 1 }\"
    to: [\"127.0.0.1:1\"]
";
            let config = uniproxy_config::from_yaml(yaml, "test.yaml").unwrap();
            let address = |_: &uniproxy_config::model::Address| Ok(SocketAddr::from(([127, 0, 0, 1], 1)));
            let svc = Arc::new(HttpService::build(&config, HttpOptions::default(), address).unwrap());
            let worker = Rc::new(Worker::new(svc, 0, None));
            let peer: SocketAddr = ([127, 0, 0, 1], 50002).into();
            let local: SocketAddr = ([127, 0, 0, 1], 80).into();
            let guest = Guest::new(Ends { client: peer.into(), local: Some(local.into()) }, None);
            let conn = Rc::new(ClientConn::of(crate::FrontId::HTTP, guest, rt::now(), Session::unlisted(peer.into())));

            // Case 1: client sends `Connection: Origin` directly alongside `Origin`.
            let h_direct = [
                Header { name: b"host", value: b"a.test" },
                Header { name: b"origin", value: b"https://app.example" },
                Header { name: b"connection", value: b"Origin" },
            ];
            let req_direct = Request { method: Method::Get, target: b"/cors1", version: Version::Http11, headers: &h_direct };
            let mut memo = Memo::new(Arrival::now());
            let Ok(mut plan) = decide(&worker, &conn, &req_direct, BodyKind::None, &mut memo) else { panic!() };
            assert!(!String::from_utf8_lossy(&plan.head).to_ascii_lowercase().contains("\r\norigin:"));
            let ticket = plan.cache_ticket.take().unwrap();
            let resp_headers: [(&[u8], &[u8]); 3] = [
                (b"cache-control", b"public, max-age=60"),
                (b"vary", b"Origin"),
                (b"content-length", b"7"),
            ];
            let mut w = ticket
                .accept_head(&uniproxy_cache::ResponseView { status: 200, headers: &resp_headers }, super::unix_now())
                .unwrap();
            assert!(w.body(b"no-cors"));
            assert!(w.finish(super::unix_now()));

            let h_clean = [
                Header { name: b"host", value: b"a.test" },
                Header { name: b"origin", value: b"https://app.example" },
            ];
            let req_clean = Request { method: Method::Get, target: b"/cors1", version: Version::Http11, headers: &h_clean };
            let mut memo = Memo::new(Arrival::now());
            assert!(
                decide(&worker, &conn, &req_clean, BodyKind::None, &mut memo).is_ok(),
                "clean Origin request must miss the variant stored from Connection: Origin"
            );

            // Case 2: a rule adds `Connection: origin` after initial client stripping, so head::request_head drops `Origin`.
            let h_rule = [
                Header { name: b"host", value: b"a.test" },
                Header { name: b"origin", value: b"https://app.example" },
                Header { name: b"x-strip", value: b"1" },
            ];
            let req_rule = Request { method: Method::Get, target: b"/cors2", version: Version::Http11, headers: &h_rule };
            let mut memo = Memo::new(Arrival::now());
            let Ok(mut plan) = decide(&worker, &conn, &req_rule, BodyKind::None, &mut memo) else { panic!() };
            assert!(
                !String::from_utf8_lossy(&plan.head).to_ascii_lowercase().contains("\r\norigin:"),
                "precondition: forwarded head must not contain Origin"
            );
            let ticket = plan.cache_ticket.take().unwrap();
            let mut w = ticket
                .accept_head(&uniproxy_cache::ResponseView { status: 200, headers: &resp_headers }, super::unix_now())
                .unwrap();
            assert!(w.body(b"no-cors"));
            assert!(w.finish(super::unix_now()));

            let req_clean2 = Request { method: Method::Get, target: b"/cors2", version: Version::Http11, headers: &h_clean };
            let mut memo = Memo::new(Arrival::now());
            assert!(
                decide(&worker, &conn, &req_clean2, BodyKind::None, &mut memo).is_ok(),
                "clean Origin request must miss the variant whose Origin was dropped via Connection"
            );
        });
    }
}
