//! Asking servers until one answers: sending the request, waiting for the response head, and
//! the retries in between (HAProxy `retries`, `retry-on`).

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use uniproxy_buf::Buf;
use uniproxy_core::lb::Lease;
use uniproxy_core::upstream::Upstream;
use uniproxy_h1::{BodyKind, Header, Status, parse_response};
use uniproxy_rt as rt;

use super::acquire::{Acquired, Choice, Kept, Tries};
use super::{BodyLimits, Client, Exchange, Fail, From};
use crate::decide::Plan;
use crate::io::{BodyError, HeadError, read_head, send};
use crate::reply::status_of;
use crate::service::{ProxyRoute, Worker};

/// How long to wait for a server's `100 Continue` before sending the body anyway: a server
/// that ignores Expect would otherwise wait for the body while we wait for its 100 (RFC 9110
/// 10.1.1 lets the body go after a reasonable time).
const EXPECT_WAIT: Duration = Duration::from_secs(1);

/// How long to look for the answer of a server that stopped taking the request body.
const EARLY_ANSWER_WAIT: Duration = Duration::from_millis(500);

/// A server's response, up to its head.
pub(super) struct Answered {
    pub server: Upstream,
    pub lease: Lease,
    pub reused: bool,
    /// Holds the head and whatever followed it.
    pub buf: Option<Buf>,
    pub head_len: usize,
    /// The server answered without taking the whole request body: what the client still sends
    /// belongs to no one.
    pub body_unread: bool,
}

/// Why one attempt gave no response.
enum Miss {
    /// The request could not be sent, or the server closed before it.
    NotSent,
    /// The server closed without an answer.
    Empty,
    Timeout,
    /// Not a retryable failure.
    Final(Fail),
}

/// The response head of one attempt.
struct GotHead {
    buf: Option<Buf>,
    len: usize,
    body_unread: bool,
}

pub(super) async fn ask<C: Client>(
    client: &mut C,
    plan: &mut Plan,
    route: &ProxyRoute,
    from: From,
    w: &Worker,
    ex: &mut Exchange,
) -> Result<Answered, Fail> {
    let mut head = std::mem::take(&mut plan.head);
    let sent = match plan.body {
        BodyKind::Length(n) => client.inline_body(n, &mut head),
        _ => 0,
    };
    // The request can be sent again only when all of it is in our hands: no body, or a body
    // that went out with the head (HAProxy keeps the same copy for its L7 retries).
    let whole = match plan.body {
        BodyKind::None => true,
        BodyKind::Length(n) => sent == n,
        BodyKind::Chunked | BodyKind::UntilClose => false,
    };
    let choice = Choice {
        w,
        route,
        picker: w.pickers[plan.route].as_ref().expect("a picker for every proxy route"),
        client_ip: from.peer.ip(),
        hash_key: plan.hash_key,
        persistence: &plan.persistence,
        prefer: from.last_server.filter(|_| route.prefer_last_server),
    };
    let mut request = Request { head, sent, body: plan.body, expect_continue: plan.expect_continue };
    let retry_on = &route.retry_on;
    let mut tries = Tries::new(route.retries, route.redispatch);
    // What cannot be repeated takes a kept connection only when it is certainly open, and never
    // for the first request of a client connection: later ones a client can send again itself
    // (HAProxy `http-reuse safe`).
    let repeatable = whole && plan.idempotent;
    let mut kept = match (repeatable, from.first) {
        (true, _) => Kept::Any,
        (false, false) => Kept::Checked,
        (false, true) => Kept::No,
    };
    loop {
        let Acquired { server, lease, reused } = choice.connection(&mut tries, kept, ex).await?;
        ex.server = Some(lease.server().addr);
        ex.server_index = Some(lease.index());
        let asked = Instant::now();
        let name_header = w.svc.site_ext[plan.site].options.send_name_header.as_deref();
        let miss = match request.send(client, &server, name_header.map(|n| (n, lease.server().addr)), route, w).await {
            Ok(got) => {
                let bytes = &got.buf.as_ref().expect("buffer").as_slice()[..got.len];
                let again = whole && tries.left() && (retry_on.statuses.contains(&status_of(bytes)) || (retry_on.junk_response && !parses(bytes, w)));
                if !again {
                    ex.ttfb = Some(asked.elapsed());
                    let GotHead { buf, len, body_unread } = got;
                    return Ok(Answered { server, lease, reused, buf, head_len: len, body_unread });
                }
                tries.failed(lease.index(), choice.is_cookies(&lease));
                continue;
            }
            Err(m) => m,
        };
        let (retry, failure) = match miss {
            Miss::NotSent | Miss::Empty if reused && repeatable => {
                kept = Kept::No; // it was dead: one more try on a new connection
                continue;
            }
            Miss::NotSent => (retry_on.conn_failure, Fail::Answer(502, "SH")),
            Miss::Empty => (retry_on.empty_response, Fail::Answer(502, "SH")),
            Miss::Timeout => (retry_on.response_timeout, Fail::Answer(504, "sH")),
            Miss::Final(f) => return Err(f),
        };
        if !(retry && whole && tries.left()) {
            return Err(failure);
        }
        tries.failed(lease.index(), choice.is_cookies(&lease));
    }
}

/// Whether a response head parses (`retry-on junk-response`).
fn parses(head: &[u8], w: &Worker) -> bool {
    let limits = uniproxy_h1::Limits { max_head_bytes: w.svc.opts.max_response_head, ..w.svc.limits };
    matches!(parse_response(head, &limits, &mut [Header::default(); 101]), Ok(Status::Complete { .. }))
}

/// The request to send, on every attempt.
struct Request {
    /// The head and the `sent` first bytes of the body.
    head: Vec<u8>,
    sent: u64,
    body: BodyKind,
    expect_continue: bool,
}

impl Request {
    /// Sends the request and waits for the response head. `name`: the field that tells the
    /// server its own address (`http-send-name-header`).
    async fn send<C: Client>(
        &mut self,
        client: &mut C,
        server: &Upstream,
        name: Option<(&str, SocketAddr)>,
        route: &ProxyRoute,
        w: &Worker,
    ) -> Result<GotHead, Miss> {
        let mut head = self.head.clone();
        if let Some((n, addr)) = name {
            crate::head::insert_header(&mut head, n.as_bytes(), addr.to_string().as_bytes());
        }
        send(server, Buf::from_vec(head), route.idle).await.map_err(|e| match e {
            BodyError::SinkTimeout => Miss::Timeout,
            _ => Miss::NotSent,
        })?;
        let mut buf = Some(rt::buf_pool().get());
        let max_head = w.svc.opts.max_response_head;
        let more = match self.body {
            BodyKind::Length(n) => n > self.sent,
            BodyKind::Chunked => true,
            BodyKind::None | BodyKind::UntilClose => false,
        };
        // Only while the client is waiting too: once its body flows, it goes on.
        if more && self.expect_continue && !client.body_started() {
            match read_head(server, &mut buf, max_head, EXPECT_WAIT).await {
                Ok(n) if status_of(&buf.as_ref().expect("buffer").as_slice()[..n]) == 100 => pass_interim(client, &mut buf, n).await?,
                Ok(len) => return Ok(GotHead { buf, len, body_unread: true }),
                Err(HeadError::Timeout { started: false }) => {
                    // The cancelled read took the buffer with it; nothing had arrived.
                    buf.get_or_insert_with(|| rt::buf_pool().get());
                }
                Err(e) => return Err(miss_of(e)),
            }
        }
        if more {
            let limits = BodyLimits { framing: &w.svc.limits, max: w.svc.opts.max_body, idle: route.idle };
            if let Err(e) = client.send_body(server, self.body, self.sent, &limits).await {
                return self.unsent_body(e, server, buf, max_head).await;
            }
        }
        loop {
            let n = read_head(server, &mut buf, max_head, route.request).await.map_err(miss_of)?;
            // Interim responses go on to the client; a 101 is final here.
            match status_of(&buf.as_ref().expect("buffer").as_slice()[..n]) {
                100 | 102..=199 => pass_interim(client, &mut buf, n).await?,
                _ => return Ok(GotHead { buf, len: n, body_unread: false }),
            }
        }
    }

    /// The body did not go through. A server that stops reading may have answered already
    /// (413, 401): that answer is better than ours.
    async fn unsent_body(&self, e: BodyError, server: &Upstream, mut buf: Option<Buf>, max_head: usize) -> Result<GotHead, Miss> {
        let fail = match e {
            BodyError::Framing(_) => Fail::Answer(400, "CR"),
            BodyError::TooLarge => Fail::Answer(413, "PR"),
            BodyError::Timeout => Fail::Answer(408, "cD"),
            BodyError::Source => Fail::Gone("CD"),
            BodyError::Sink | BodyError::SinkTimeout => {
                if let Ok(len) = read_head(server, &mut buf, max_head, EARLY_ANSWER_WAIT).await
                    && status_of(&buf.as_ref().expect("buffer").as_slice()[..len]) >= 200
                {
                    return Ok(GotHead { buf, len, body_unread: true });
                }
                if matches!(e, BodyError::SinkTimeout) { Fail::Answer(504, "sD") } else { Fail::Answer(502, "SD") }
            }
        };
        Err(Miss::Final(fail))
    }
}

/// Passes on the interim response in the first `n` bytes of `buf`.
async fn pass_interim<C: Client>(client: &mut C, buf: &mut Option<Buf>, n: usize) -> Result<(), Miss> {
    let b = buf.as_mut().expect("buffer");
    let passed = client.interim(&b.as_slice()[..n]).await;
    b.advance(n);
    passed.map_err(|_| Miss::Final(Fail::Gone("CD")))
}

fn miss_of(e: HeadError) -> Miss {
    match e {
        HeadError::Closed => Miss::Empty,
        HeadError::Timeout { .. } => Miss::Timeout,
        HeadError::Truncated | HeadError::TooLarge | HeadError::Io(_) => Miss::Final(Fail::Answer(502, "SH")),
    }
}
