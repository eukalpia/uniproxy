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
mod attempt;
mod compress;
mod duplex;
mod respond;

use std::net::SocketAddr;
use std::time::Duration;

use uniproxy_buf::Buf;
use uniproxy_config::model::HeaderRules;
use uniproxy_core::upstream::Upstream;
use uniproxy_h1::{BodyKind, Limits, Response};

use crate::decide::Plan;
use crate::io::{BodyError, Idle, Tap};
use crate::reply::Pages;
use crate::service::{RouteRt, Worker};

pub(crate) use compress::{Coding, CompressReq};

/// What happened to one request, for the access log and the statistics.
#[derive(Debug)]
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
    /// HAProxy's two-letter termination state: who ended the exchange, and when.
    pub term: &'static str,
    /// The request's unique id (`unique-id-format`), for `%ID`.
    pub unique_id: Option<Vec<u8>>,
    /// Captured request and response headers, for `%hr` and `%hs`.
    pub req_captures: Vec<Option<Vec<u8>>>,
    pub resp_captures: Vec<Option<Vec<u8>>>,
    /// The request was read to its end: the next one can follow on the same connection.
    pub request_read: bool,
}

impl Exchange {
    pub(crate) fn new() -> Exchange {
        Exchange {
            status: 0,
            bytes_out: 0,
            server: None,
            server_index: None,
            connect: None,
            ttfb: None,
            retries: 0,
            term: "--",
            unique_id: None,
            req_captures: Vec::new(),
            resp_captures: Vec::new(),
            request_read: false,
        }
    }

    /// The proxy answered by itself with `response`, before any server was chosen.
    pub(crate) fn answered(&mut self, response: &[u8]) {
        self.status = crate::reply::status_of(response);
        self.bytes_out = response.len() as u64;
        self.term = if self.status >= 400 { "PR" } else { "--" };
    }
}

/// A header list that a step has rewritten.
type Owned = Vec<(Vec<u8>, Vec<u8>)>;

/// The client connection can no longer be written to.
pub(crate) struct Gone;

/// Limits on a request body on its way to the server.
pub(crate) struct BodyLimits<'a> {
    pub framing: &'a Limits,
    /// `limits.max_body`, for bodies whose length is not declared.
    pub max: Option<u64>,
    pub idle: Idle<'a>,
}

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
}

/// A response body on its way from the server.
pub(crate) struct Body<'a> {
    pub server: &'a Upstream,
    /// Bytes already read from the server.
    pub buf: &'a mut Option<Buf>,
    /// The server's framing.
    pub kind: BodyKind,
    pub limits: &'a Limits,
    pub idle: Idle<'a>,
    /// Compresses the body, when the response is compressed.
    pub coding: Option<&'a mut Coding>,
    /// Sees every body byte the client gets.
    pub tap: Tap<'a>,
}

/// The request side of a client: what it sends.
pub(crate) trait Intake {
    /// Checks what has already arrived, before any server is contacted. `Err` is the status to
    /// refuse with.
    fn check(&self, plan: &Plan, limits: &Limits) -> Result<(), u16>;

    /// Moves body bytes that have already arrived behind the request head, so that a small
    /// request takes one write. Only for a body of known length; returns how many bytes.
    fn inline_body(&mut self, length: u64, head: &mut Vec<u8>) -> u64;

    /// Sends the rest of the request body, of which `sent` bytes went with the head.
    async fn send_body(&mut self, server: &Upstream, body: BodyKind, sent: u64, limits: &BodyLimits<'_>) -> Result<(), BodyError>;
}

/// The response side of a client: what it gets.
pub(crate) trait Outlet {
    /// Passes on an interim (1xx) response head.
    async fn interim(&mut self, head: &[u8]) -> Result<(), Gone>;

    /// Queues a response head; it is written with the first body bytes. `Err` when the
    /// protocol cannot carry it.
    fn start(&mut self, head: &Head<'_>) -> Result<(), ()>;

    /// Writes the queued head and the body. Returns the bytes written.
    async fn relay(&mut self, body: Body<'_>) -> Result<u64, BodyError>;

    /// Writes the queued head of a 101 and connects both sides until one ends.
    async fn tunnel(&mut self, server: &Upstream, early: &[u8], idle: Duration);

    /// Sends a complete response of the proxy itself (HTTP/1.1 bytes); without its body when
    /// `head_only`.
    async fn answer(&mut self, response: Vec<u8>, head_only: bool) -> Result<(), Gone>;
}

/// Where a request comes from, as far as choosing a server connection goes.
#[derive(Debug, Clone, Copy)]
pub(crate) struct From {
    pub peer: SocketAddr,
    /// The first request of its client connection.
    pub first: bool,
    /// The server this client connection used last (`prefer_last_server`).
    pub last_server: Option<usize>,
}

/// Why an exchange ended before its response could be passed on.
enum Fail {
    /// The proxy answers with its page for the status; the second part is the termination state.
    Answer(u16, &'static str),
    /// Nothing can be answered.
    Gone(&'static str),
}

/// A request on its way to a server.
struct Request {
    /// The head and the `sent` first bytes of the body.
    head: Vec<u8>,
    sent: u64,
    body: BodyKind,
}

impl Request {
    /// Takes the head out of `plan`, and what has already arrived of the body.
    fn of(plan: &mut Plan, inn: &mut impl Intake) -> Request {
        let mut head = std::mem::take(&mut plan.head);
        let sent = match plan.body {
            BodyKind::Length(n) => inn.inline_body(n, &mut head),
            _ => 0,
        };
        Request { head, sent, body: plan.body }
    }

    /// Whether all of it is in our hands, so that it can be sent again (HAProxy keeps the same
    /// copy for its L7 retries).
    fn whole(&self) -> bool {
        match self.body {
            BodyKind::None => true,
            BodyKind::Length(n) => self.sent == n,
            BodyKind::Chunked | BodyKind::UntilClose => false,
        }
    }

    /// The bytes for the server at `addr`, with the field that tells it its own address
    /// (`http-send-name-header`).
    fn bytes_for(&self, addr: SocketAddr, plan: &Plan, w: &Worker) -> Buf {
        let mut head = self.head.clone();
        if let Some(name) = w.svc.site_ext[plan.site].options.send_name_header.as_deref() {
            crate::head::insert_header(&mut head, name.as_bytes(), addr.to_string().as_bytes());
        }
        Buf::from_vec(head)
    }
}

/// Runs `plan` for a client. Returns whether the client connection can be used again.
pub(crate) async fn run<I: Intake, O: Outlet>(inn: &mut I, out: &mut O, mut plan: Plan, from: From, w: &Worker, ex: &mut Exchange) -> bool {
    let RouteRt::Proxy(route) = &w.svc.routes[plan.route] else { unreachable!("redirects are answered while deciding") };
    ex.unique_id = plan.unique_id.take();
    ex.req_captures = std::mem::take(&mut plan.captures);
    let snapshot = plan.snapshot.take();
    let pages = Pages { w, site: plan.site, route: plan.route, snap: snapshot.as_deref() };

    let outcome = match inn.check(&plan, &w.svc.limits) {
        Err(status) => Err(Fail::Answer(status, "CR")),
        Ok(()) => {
            let request = Request::of(&mut plan, inn);
            ex.request_read = request.whole();
            if request.whole() {
                attempt::run(out, &request, &mut plan, route, from, pages, ex).await
            } else {
                duplex::run(inn, out, &request, &mut plan, route, from, pages, ex).await
            }
        }
    };
    let keep = match outcome {
        Ok(keep) => keep,
        Err(Fail::Gone(term)) => {
            ex.term = term;
            false
        }
        Err(Fail::Answer(status, term)) => {
            ex.status = status;
            ex.term = term;
            let page = pages.render(status, true);
            ex.bytes_out += page.len() as u64;
            let _ = out.answer(page, plan.client_head).await;
            false
        }
    };
    if !plan.trackers.is_empty() && ex.status != 0 {
        let now_ms = uniproxy_rt::now().saturating_duration_since(w.svc.epoch).as_millis() as u64;
        crate::stick::on_response(&plan.trackers, ex.status, ex.bytes_out, now_ms);
    }
    keep
}
