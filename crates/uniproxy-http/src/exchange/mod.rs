//! One request's exchange with a server, the same for HTTP/1 and HTTP/2 clients.
//!
//! The protocol of the client is behind two traits, one per direction: [`Intake`] is how its
//! body is read, [`Outlet`] how a response is written. Everything else (choosing and connecting to a server, retries, the
//! response rules, cookies, compression, the cache, reusing the server connection, what an
//! error means) is here once, so the two protocols cannot drift apart.
//!
//! There are two ways through. A request that is in our hands whole (no body, or a small one)
//! can be sent again, and `attempt` tries servers until one answers. A body that is still on
//! its way passes through once, and `duplex` passes the answer back at the same time: servers
//! may answer before they have read everything, or as they read.
//!
//! Every wait has a limit: a peer that stops reading or writing costs its own request, never
//! a server connection or a client slot for good.

mod acquire;
mod ahead;
mod attempt;
mod checkcache;
mod compress;
mod disk;
mod duplex;
mod facts;
mod fetch;
mod flow;
mod live;
mod moved;
mod opened;
mod pieces;
mod recode;
mod respond;
mod sizes;
mod source;
mod stored;
mod watch;
mod whose;

use std::cell::{Cell, RefCell};
use std::pin::pin;
use std::rc::Rc;

use uniproxy_acl::ctx::BackConn;
use uniproxy_addr::Addr;
use uniproxy_buf::Buf;
use uniproxy_cache::Status;
use uniproxy_config::model::HeaderRules;
use uniproxy_core::cut::Fate;
use uniproxy_core::pace::{Pace, Way};
use uniproxy_core::lb::Seat;
use uniproxy_core::pipe::Patience;
use uniproxy_h1::{BodyKind, Limits, Response};
use uniproxy_rt::{AsyncStream, Leaving};

use crate::ctx::Usage;
use crate::decide::{Plan, Times};
use crate::io::{BodyError, BodyLimits, Idle, Tap};
use crate::mirror::Duplicate;
use crate::reply::Pages;
use crate::server_conn::ServerConn;
use crate::service::{ProxyRoute, RouteRt, Worker};
use crate::timeline::Stages;
use watch::{Caller, Watch};

pub(crate) use compress::{Coding, CompressReq, Openings, for_server};
pub(crate) use recode::Recoded;
pub(crate) use sizes::Sizes;
pub(crate) use source::{Source, fill, read_body};

/// What happened to one request, for the access log and the statistics.
#[derive(Debug)]
pub(crate) struct Exchange {
    pub status: u16,
    /// What the client sent for this request: its head, and the body as far as it was read.
    pub bytes_in: u64,
    /// What has gone to the client. It counts as it goes: also what a client got that left before
    /// the end.
    pub bytes_out: Cell<u64>,
    pub server: Option<Addr>,
    /// The number (`Server::number`) of the server that handled the request.
    pub served_by: Option<u64>,
    /// The last server that was tried, reached or not.
    pub tried: Option<Seat>,
    pub ahead: Ahead,
    /// The connection to the server, for a log format that asks for it.
    pub back: Option<Box<Back>>,
    /// The connection to the server was made for this request.
    pub fresh: bool,
    pub stages: Stages,
    pub retries: u32,
    /// A retry went to another server.
    pub redispatched: bool,
    /// Bytes to servers and from them.
    pub to_server: u64,
    pub from_server: u64,
    /// The limits that apply, once a server was to be asked.
    pub times: Option<Times>,
    /// What the server answered.
    pub answer: Option<Answer>,
    /// How the response was compressed here.
    pub coding: Option<&'static str>,
    /// The response came from the cache.
    pub cached: bool,
    /// What the cache has done for the request. `None`: there is none.
    pub cache: Option<uniproxy_cache::Status>,
    /// A rule has refused the request.
    pub denied: bool,
    /// HAProxy's two-letter termination state: who ended the exchange, and when.
    pub term: &'static str,
    /// Whether the connection to the server was cut, which `term` cannot tell from the server
    /// closing it.
    pub fate: Option<Fate>,
    pub resets: Resets,
    /// HAProxy's letters for the persistence cookie, of the client and of the response.
    pub cookies: [u8; 2],
    /// The request was read to its end: the next one can follow on the same connection.
    pub request_read: bool,
}

/// The codes that the two sides have broken off their streams of the request with (HTTP/2, HTTP/3).
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Resets {
    pub client: Option<u64>,
    /// Of the server that was asked last.
    pub server: Option<u64>,
}

/// How many waited in a queue when the request came to it: the queue of its server, and that of
/// all of them.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Ahead {
    pub server: usize,
    pub pool: usize,
}

/// What a server answered, before the rules on the response.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Answer {
    pub status: u16,
    /// `1.1`
    pub version: &'static str,
}

/// What stays of a connection to a server.
#[derive(Debug)]
pub(crate) struct Back {
    pub conn: BackConn,
    pub alpn: Option<Vec<u8>>,
    /// The chain the backend presented, and the SNI sent to it: kept only when the rules read them.
    pub cert_chain: Option<Vec<u8>>,
    pub sni: Option<Vec<u8>>,
    pub keys: Option<uniproxy_tls::SessionKeys>,
    pub socket: uniproxy_rt::Handle,
    /// As it was when the response came.
    pub usage: Usage,
}

impl Back {
    /// `ssl_s_*` and `ssl_bc_sni` for the access log.
    pub(crate) fn fact(&self, which: uniproxy_acl::fact::Fact) -> Option<uniproxy_acl::sample::Sample<'_>> {
        use std::borrow::Cow;
        use uniproxy_acl::fact::Fact;
        use uniproxy_acl::sample::Sample;
        match which {
            Fact::BackendChain => Some(Sample::Bin(Cow::Borrowed(self.cert_chain.as_deref()?))),
            Fact::BackendSni => Some(Sample::Str(Cow::Borrowed(self.sni.as_deref()?))),
            Fact::ServerKey(which) => uniproxy_core::greeting::key_of(self.keys.as_ref()?, which),
            Fact::ServerPath(what) => uniproxy_core::path::sample(&self.socket.path(), what),
            _ => self.usage.fact(which),
        }
    }
}

impl Exchange {
    /// The exchange of a request with a head of `head_len` bytes.
    pub(crate) fn new(head_len: usize) -> Exchange {
        Exchange {
            status: 0,
            bytes_in: head_len as u64,
            bytes_out: Cell::new(0),
            server: None,
            served_by: None,
            tried: None,
            ahead: Ahead::default(),
            back: None,
            fresh: false,
            stages: Stages::default(),
            retries: 0,
            redispatched: false,
            to_server: 0,
            from_server: 0,
            times: None,
            answer: None,
            coding: None,
            cached: false,
            cache: None,
            denied: false,
            term: "--",
            fate: None,
            resets: Resets::default(),
            cookies: *b"--",
            request_read: false,
        }
    }

    /// Goes on with what was seen by somebody who has asked the server for this one.
    fn adopt(&mut self, other: Exchange) {
        let bytes_out = std::mem::take(&mut self.bytes_out);
        *self = Exchange { bytes_in: self.bytes_in, bytes_out, cache: self.cache, cookies: self.cookies, request_read: self.request_read, ..other };
    }

    /// See [`Fate::end`].
    fn end(&self, seen: &'static str) -> &'static str {
        self.fate.as_ref().map_or(seen, |fate| fate.end(seen))
    }

    /// Counts the bytes that have gone to `server` and come from it, and takes down how it ended.
    fn moved(&mut self, server: &ServerConn) {
        let (up, down) = server.take_moved();
        self.to_server += up;
        self.from_server += down;
        self.resets.server = server.reset_code();
        if let Some(back) = &mut self.back {
            // (A stream has its number only once the request is on its way.)
            back.usage.stream = server.usage().stream;
        }
    }

    /// The termination state of an exchange that is given up now, by the client's doing.
    pub(crate) fn abandoned(&self) -> &'static str {
        match (self.times, self.stages) {
            (Some(_), Stages { queued: None, .. }) => "CQ",
            (Some(_), Stages { connected: None, .. }) => "CC",
            (Some(_), Stages { answered: None, .. }) => "CH",
            _ => "CD",
        }
    }

    /// The client left (or was made to) before there was a response.
    pub(crate) fn left_early(&self) -> bool {
        matches!(self.term, "CQ" | "CC" | "CH" | "KQ" | "KC" | "KH")
    }

    /// The proxy answered by itself with `response`, before any server was chosen.
    pub(crate) fn answered(&mut self, response: &[u8]) {
        self.status = crate::reply::status_of(response);
        self.bytes_out.set(response.len() as u64);
        self.term = if self.status >= 400 { "PR" } else { "--" };
    }

    /// A rule has broken off the connection of the client: nothing is answered.
    pub(crate) fn parted(&mut self) {
        (self.status, self.denied, self.term) = (0, true, "PR");
    }
}

/// A header list that a step has rewritten.
type Owned = Vec<(Vec<u8>, Vec<u8>)>;

/// The client connection can no longer be written to.
pub(crate) struct Gone;

/// A response head for the client.
pub(crate) struct Head<'a> {
    pub resp: Response<'a, 'a>,
    /// The site's then the route's `response_headers`.
    pub rules: [&'a HeaderRules; 2],
    /// How the body follows. HTTP/2 only needs to know whether there is one, and its length.
    pub body: BodyKind,
    /// `Content-Length` of a response without a body (HEAD, 304), describing the
    /// representation.
    pub keep_length: Option<&'a [u8]>,
    pub close: bool,
    /// A protocol switch (101).
    pub upgrade: bool,
    /// The proxy's own `alt-svc`, for a response without one.
    pub alt_svc: Option<&'a [u8]>,
    /// Whether it is compressed depends on `Accept-Encoding`.
    pub varies: bool,
    /// Behind an empty body trailers may follow.
    pub goes_on: bool,
}

impl<'a> Head<'a> {
    /// The fields for the client, without those that frame the body. `upgrade` keeps the `Upgrade`
    /// field.
    pub fn fields(&self, upgrade: bool, mut field: impl FnMut(&'a [u8], &'a [u8])) {
        let mut alt_svc = self.alt_svc;
        self.lasting(upgrade, |name, value| {
            if alt_svc.is_some() && name.eq_ignore_ascii_case(b"alt-svc") {
                alt_svc = None;
            }
            field(name, value);
        });
        if let Some(value) = alt_svc {
            field(b"alt-svc", value);
        }
    }

    /// Those of them that a cache may keep. Whatever the rules make of `Vary`, a compressed body must
    /// not come to a client that cannot read it.
    pub fn lasting(&self, upgrade: bool, mut field: impl FnMut(&'a [u8], &'a [u8])) {
        let mut varies = self.varies;
        crate::head::end_to_end(&self.resp, &self.rules, upgrade, |name, value| {
            if varies && name.eq_ignore_ascii_case(b"vary") {
                varies = !value.split(|b| *b == b',').any(|of| matches!(of.trim_ascii(), b"*") || of.trim_ascii().eq_ignore_ascii_case(b"accept-encoding"));
            }
            field(name, value);
        });
        if varies {
            field(b"vary", b"accept-encoding");
        }
    }
}

/// A response body on its way to the client.
pub(crate) struct Body<'a> {
    pub source: Source<'a>,
    /// Bytes already read from it.
    pub buf: &'a mut Option<Buf>,
    /// The server's framing.
    pub kind: BodyKind,
    pub limits: &'a Limits,
    pub idle: Idle<'a>,
    /// Compresses the body, when the response is compressed.
    pub coding: Option<&'a mut Coding>,
    /// Sees every body byte the client gets.
    pub tap: Tap<'a>,
    /// An HTTP/1 client asked for the trailers (`TE: trailers`). HTTP/2 clients always get them.
    pub trailers: bool,
    /// Counts what the client gets.
    pub sent: &'a Cell<u64>,
}

/// What [`Intake::inline_body`] moved.
pub(crate) struct Inlined {
    /// Bytes of the body.
    pub sent: u64,
    /// That was all of it.
    pub whole: bool,
}

/// A request body up to this size goes out with its head.
const INLINE_BODY: usize = 16 * 1024;

/// The request side of a client: what it sends.
pub(crate) trait Intake {
    /// Checks what has already arrived, before any server is contacted. `Err` is the status to
    /// refuse with.
    fn check(&self, plan: &Plan, limits: &Limits) -> Result<(), u16>;

    /// Moves body bytes that have already arrived behind the request head, about `most` of
    /// them, so that a small request takes one write and can be sent again. A chunked body
    /// moves whole or not at all.
    fn inline_body(&mut self, body: BodyKind, most: usize, head: &mut Vec<u8>) -> Inlined;

    /// A body that is in our hands whole, and too large to go with the head: it is sent behind it, as often as the
    /// request is.
    fn rest(&mut self) -> Option<Rc<Vec<u8>>> {
        None
    }

    /// Sends the rest of the request body, of which `sent` bytes went with the head, and adds
    /// what arrives of it to `arrived`.
    async fn send_body<T: AsyncStream>(
        &mut self,
        server: &T,
        body: BodyKind,
        sent: u64,
        how: &BodyLimits<'_>,
        arrived: &Cell<u64>,
    ) -> Result<(), BodyError>;
}

/// The response side of a client: what it gets.
pub(crate) trait Outlet {
    /// Whether a large body can go to it through a pipe.
    fn takes_pipes(&self) -> bool {
        false
    }

    /// Passes on an interim (1xx) response head.
    async fn interim(&mut self, head: &Response<'_, '_>) -> Result<(), Gone>;

    /// Sends one 103 Early Hints response for each list of fields, before the answer. A client
    /// that cannot take them gets nothing.
    async fn early_hints(&mut self, groups: &[Vec<(Vec<u8>, Vec<u8>)>]) -> Result<(), Gone> {
        _ = groups;
        Ok(())
    }

    /// Queues a response head; it is written with the first body bytes. `Err` when the
    /// protocol cannot carry it.
    fn start(&mut self, head: &Head<'_>) -> Result<(), ()>;

    /// Writes the queued head and the body.
    async fn relay(&mut self, body: Body<'_>) -> Result<(), BodyError>;

    /// Writes the queued head of a 101 and connects both sides until one ends. `count` is told
    /// about the bytes from the client and to it.
    async fn tunnel(&mut self, server: &ServerConn, early: &[u8], patience: Patience, pace: &Pace, count: &dyn Fn(Way, u64));

    /// Sends a complete response of the proxy itself (HTTP/1.1 bytes), the body under the limits
    /// of `pace`; without its body when `head_only`.
    async fn answer(&mut self, response: Vec<u8>, head_only: bool, pace: &Pace) -> Result<(), Gone>;

    /// Tells the client that no server has looked at the request, if the protocol can. HTTP/2
    /// clients then send it again by themselves, whatever it is.
    fn refuse(&mut self) -> bool {
        false
    }
}

/// Where a request comes from, as far as choosing a server connection goes.
#[derive(Debug, Clone, Copy)]
pub(crate) struct From<'a> {
    pub peer: Addr,
    /// The client's addresses (peer and local); `None` if the local address is unknown.
    pub client: Option<uniproxy_core::announce::Client<'a>>,
    pub session: &'a uniproxy_core::sessions::Session,
    /// A trusted proxy sends it, and may send those of others over the same connection.
    pub via: bool,
    /// The first request of its client connection.
    pub first: bool,
    /// The number of the server this client connection used last (`prefer_last_server`).
    pub last_server: Option<u64>,
}

impl From<'_> {
    /// The client connection that a connection to a server may be for alone, once a user is signed in on it
    /// (NTLM, Negotiate). `signing`: the user is only about to be, which takes several messages. Of those who
    /// come through a proxy nobody else has a use for a connection in that state, and none may have it later.
    fn owner(&self, signing: bool) -> Option<u64> {
        self.session.as_owner().filter(|_| signing || !self.via)
    }
}

/// Why an exchange ended before its response could be passed on.
enum Fail {
    /// The proxy answers with its page for the status; the second part is the termination state.
    Answer(u16, &'static str),
    /// Nothing can be answered.
    Gone(&'static str),
    /// The server has not looked at the request (HTTP/2), and we cannot send it again: its body
    /// has passed through. The client can.
    Refused,
    /// The client is to ask the server at this place itself (`redirect` of a server).
    Moved(std::sync::Arc<str>),
}

/// A request on its way to a server.
struct Request {
    /// The head and the `sent` first bytes of the body.
    head: Vec<u8>,
    sent: u64,
    body: BodyKind,
    /// What becomes of the body, if the server gets it in another coding.
    recoded: Option<Box<Recoded>>,
    /// Nothing more of it comes from the client.
    arrived: bool,
    /// What follows `head` each time.
    rest: Option<Rc<Vec<u8>>>,
    /// All of it is in our hands, so that it can be sent again (HAProxy keeps the same copy for
    /// its L7 retries).
    whole: bool,
    /// The bandwidth limits of its body, and of the response.
    pace: Pace,
    /// A copy for a `mirror`, which waits for the rest of the body.
    copy: RefCell<Option<Box<Duplicate>>>,
}

impl Request {
    /// Takes the head out of `plan`, and what has already arrived of the body.
    fn of(plan: &mut Plan, inn: &mut impl Intake) -> Result<Request, Fail> {
        let mut head = std::mem::take(&mut plan.head);
        let most = match (plan.body, plan.max_body) {
            // Its size is checked on the way (a declared length has been already).
            (BodyKind::Chunked, Some(max)) => INLINE_BODY.min(usize::try_from(max).unwrap_or(usize::MAX)),
            _ => INLINE_BODY,
        };
        let mut early = Vec::new();
        let Inlined { sent, mut whole } = match plan.body {
            BodyKind::None => Inlined { sent: 0, whole: true },
            body if plan.recoded.is_none() => inn.inline_body(body, most, &mut head),
            body => inn.inline_body(body, most, &mut early),
        };
        let (mut recoded, arrived) = (plan.recoded.take(), whole);
        if let Some(r) = &mut recoded {
            whole &= r.begin(early, &mut head).map_err(|fault| duplex::clients_fault(&fault.into(), false))?;
        }
        Ok(Request { head, sent, body: plan.body, recoded, arrived, rest: inn.rest(), whole, pace: std::mem::take(&mut plan.pace), copy: RefCell::new(None) })
    }

    /// The request for the first message of a connection to a server (`backend_tls.early_data`), if it may go there: it does
    /// nothing by coming twice, and either the client has said it like that, or the route asks again when a server does not
    /// want it so (`retry_on: 0rtt-rejected`), as in HAProxy. What the server is told of itself or of a trace is
    /// not known yet then: such a request waits for its connection.
    fn for_first_message(&self, plan: &Plan, route: &ProxyRoute, w: &Worker) -> Option<Vec<u8>> {
        let is_early = plan.early.as_ref().is_some_and(|early| early.is_pending());
        let knows_all = w.svc.tracing.is_none() && w.svc.site_ext[plan.site].options.send_name_header.is_none();
        if !(plan.safe && self.body == BodyKind::None && !plan.upgrade && plan.fastcgi.is_none() && knows_all && (is_early || route.retry_on.zero_rtt_rejected)) {
            return None;
        }
        let mut head = self.head.clone();
        if is_early {
            crate::head::insert_header(&mut head, crate::early::FIELD, b"1");
        }
        Some(head)
    }

    /// The bytes for the server of `conn`, with the field that tells it its own address
    /// (`http-send-name-header`) and those of the trace.
    fn bytes_for(&self, conn: &acquire::Acquired, plan: &Plan, w: &Worker) -> Buf {
        let addr = conn.server.transport().addr;
        let mut head = self.head.clone();
        if let Some(name) = w.svc.site_ext[plan.site].options.send_name_header.as_deref()
            && !crate::head::is_framing_or_hop(name.as_bytes())
            && !name.eq_ignore_ascii_case("host")
        {
            crate::head::insert_header(&mut head, name.as_bytes(), addr.to_string().as_bytes());
        }
        if plan.early.as_ref().is_some_and(|early| early.is_pending()) {
            crate::head::insert_header(&mut head, crate::early::FIELD, b"1");
        }
        if let Some(span) = &conn.trace {
            span.fields.write(&mut head);
            span.sends(&head, conn.server.transport().tls().is_some(), conn.server.is_http2());
        }
        Buf::from_vec(head)
    }
}

/// The letter for the client's cookie, now that its server can be looked up: known and up, or not.
fn cookie_letter(plan: &Plan, w: &Worker) -> u8 {
    let p = &plan.persistence;
    let (b'V', Some(cookie), Some(picker)) = (p.cookie_letter, &p.cookie, &w.pickers[plan.route]) else { return p.cookie_letter };
    let named = |forced| picker.find(uniproxy_core::lb::Meant::Cookie(&cookie.server), &[], forced);
    match (named(false), named(true)) {
        (Some(_), _) => b'V',
        (None, Some(_)) => b'D',
        (None, None) => b'I',
    }
}

/// Runs `plan` for a client. Returns whether the client connection can be used again. `leaving`
/// tells when the client has left; without it the caller drops all this then.
pub(crate) async fn run<I: Intake, O: Outlet>(inn: &mut I, out: &mut O, mut plan: Plan, from: From<'_>, leaving: &mut Leaving, w: &Rc<Worker>, ex: &mut Exchange) -> bool {
    let RouteRt::Proxy(route) = &w.svc.routes[plan.route] else { unreachable!("redirects are answered while deciding") };
    ex.times = Some(plan.times);
    if plan.persistence.cookie_letter != 0 {
        ex.cookies = [cookie_letter(&plan, w), b'N'];
    }
    let snapshot = plan.snapshot.clone();
    let pages = Pages { w, site: plan.site, route: plan.route, snap: snapshot.as_deref() };

    let outcome = match inn.check(&plan, &w.svc.limits) {
        Err(status) => Err(Fail::Answer(status, "CR")),
        Ok(()) => 'done: {
            if !plan.early_hints.is_empty() && out.early_hints(&plan.early_hints).await.is_err() {
                break 'done Err(Fail::Gone("CD"));
            }
            if let Some(found) = plan.stored.take() {
                // No server is asked yet. Boxed, for the same reason as below.
                ex.times = None;
                match Box::pin(stored::look(found)).await {
                    stored::Looked::Fresh(served) => {
                        ex.request_read = !stored::has_body(&plan);
                        stored::tell(ex, &plan, pages, Status::Hit);
                        let ready = stored::Ready::of(served, Status::Hit);
                        break 'done Box::pin(stored::send(out, &ready, &mut plan, from.session, pages, ex)).await;
                    }
                    stored::Looked::Miss(ticket) => plan.cache_ticket = ticket,
                }
                ex.times = Some(plan.times);
            }
            if let (Some(files), Some(ask)) = (&route.files, plan.ask.take()) {
                // No server is asked yet. Boxed, for the same reason as below.
                ex.times = None;
                if let Some(served) = Box::pin(disk::serve(out, ask, &mut plan, (route, files), from.session, pages, ex)).await {
                    ex.request_read = plan.body == BodyKind::None;
                    break 'done served;
                }
                ex.times = Some(plan.times);
            }
            if plan.fastcgi.as_ref().is_some_and(|asked| asked.is_too_large(&plan.head)) {
                // (Before anybody hears of it. What is added to the head later is counted when it is sent.)
                break 'done Err(Fail::Answer(431, "PR"));
            }
            if let Some((ticket, how)) = plan.cache_ticket.take().map(|ticket| fetch::how(ticket, &plan, route)) {
                let to = &mut Caller { out: &mut *out, watch: Watch::new(&mut *leaving, route.abort_on_close) };
                let served = match how {
                    fetch::How::Alone => fetch::Served::Alone(ticket),
                    // Boxed, for the same reason as below.
                    fetch::How::Shared => Box::pin(fetch::serve(to, ticket, &mut plan, from, w, pages, ex)).await,
                    fetch::How::InPieces(first) => Box::pin(pieces::serve(to, (ticket, first), &mut plan, from, w, pages, ex)).await,
                };
                match served {
                    fetch::Served::Done(served) => {
                        ex.request_read = !stored::has_body(&plan);
                        break 'done served;
                    }
                    fetch::Served::Alone(ticket) => plan.cache_ticket = Some(ticket),
                }
            }
            if let Some(status) = plan.cache_ticket.as_ref().map(|ticket| ticket.status()).or(plan.cache) {
                stored::tell(ex, &plan, pages, status);
            }
            let mut request = match Request::of(&mut plan, inn) {
                Ok(request) => request,
                Err(fail) => break 'done Err(fail),
            };
            ex.request_read = request.whole;
            ex.bytes_in += request.sent;
            if plan.fastcgi.is_some() && (request.body == BodyKind::Chunked || request.recoded.is_some()) && !request.whole {
                // An application reads as much as it is told: PHP would take the body for empty.
                Err(Fail::Answer(411, "PR"))
            } else {
                if let Some(mirror) = &route.mirror
                    && !(plan.ours || plan.upgrade)
                {
                    let framing = if request.recoded.is_some() { BodyKind::Chunked } else { request.body };
                    request.copy = RefCell::new(mirror.begin(&request.head, (framing, request.whole), &plan, &from, w));
                }
                // What goes with the head goes in one piece, when it is its turn.
                request.pace.turn(Way::Up, request.sent as usize, |_| {}).await;
                let to = &mut Caller { out: &mut *out, watch: Watch::new(leaving, route.abort_on_close) };
                let outcome = if request.whole {
                    pin!(attempt::run(to, &request, &mut plan, route, from, pages, ex)).await
                } else {
                    let (arrived, recoded, before) = (Cell::new(0), request.recoded.take(), ex.bytes_in);
                    let txn = plan.txn.clone();
                    // Boxed: every connection would carry the state of it, which is large.
                    let mut run = Box::pin(duplex::run(inn, to, (&request, recoded), &mut plan, route, from, pages, ex, &arrived));
                    let outcome = live::telling(txn.as_deref(), |s| s.moved_so_far(Some(before + arrived.get()), None), run.as_mut()).await;
                    drop(run);
                    ex.bytes_in += arrived.get();
                    outcome
                };
                match outcome {
                    Err(Fail::Moved(prefix)) => Box::pin(moved::answer(out, &prefix, &request, &plan, pages, ex)).await,
                    other => other,
                }
            }
        }
    };
    let keep = match outcome {
        Ok(keep) => keep,
        Err(Fail::Gone(term)) => {
            ex.term = term;
            false
        }
        Err(Fail::Refused) if out.refuse() => {
            (ex.status, ex.term) = (503, "SC");
            false
        }
        Err(fail) => {
            let (status, term) = match fail {
                Fail::Answer(status, term) => (status, term),
                _ => (503, "SC"),
            };
            ex.status = status;
            ex.term = ex.end(term);
            let page = pages.render(status, true, ex);
            *ex.bytes_out.get_mut() += page.len() as u64;
            let _ = out.answer(page, plan.client_head, &Pace::default()).await;
            false
        }
    };
    ex.term = ex.end(ex.term);
    keep
}
