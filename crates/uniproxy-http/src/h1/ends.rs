//! The client's two sides of an exchange over HTTP/1.

use std::cell::{Cell, RefCell};
use std::time::Duration;

use uniproxy_buf::Buf;
use uniproxy_core::pace::{Pace, Way};
use uniproxy_core::pipe::{Patience, pipe_at};
use uniproxy_h1::{BodyKind, Limits, Response};
use uniproxy_rt::AsyncStream;

use super::STREAM_BUF;
use crate::decide::Plan;
use crate::exchange::{Body, Gone, Head, Inlined, Intake, Outlet, Source};
use crate::files::{send_file, send_parts};
use crate::io::{self, BodyError, BodyLimits, Idle, forward_chunked, forward_encoded, forward_length, forward_until_close, send, send_bytes};
use crate::reply;
use crate::server_conn::ServerConn;

/// What an HTTP/1 client sends.
pub(super) struct Http1In<'a, C> {
    pub io: &'a C,
    /// Bytes received and not used yet: the request body, then the next request.
    pub buf: &'a mut Option<Buf>,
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

    async fn send_body(
        &mut self,
        server: &ServerConn,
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
pub(super) struct Counting<'a, C> {
    pub io: &'a C,
    pub sent: &'a Cell<u64>,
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

    async fn shutdown_write(&self) -> std::io::Result<()> {
        self.io.shutdown_write().await
    }

    async fn send_parts(&self, parts: [&[u8]; 2]) -> std::io::Result<usize> {
        self.count(self.io.send_parts(parts).await)
    }

    async fn send_file(&self, head: &[u8], file: &uniproxy_rt::file::File, at: u64, most: usize) -> std::io::Result<usize> {
        self.count(self.io.send_file(head, file, at, most).await)
    }

    fn send_parts_now(&self, parts: [&[u8]; 2]) -> Option<std::io::Result<usize>> {
        self.io.send_parts_now(parts).map(|done| self.count(done))
    }

    fn send_file_now(&self, head: &[u8], file: &uniproxy_rt::file::File, at: u64, most: usize) -> Option<std::io::Result<usize>> {
        self.io.send_file_now(head, file, at, most).map(|done| self.count(done))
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
pub(super) fn room() -> Vec<u8> {
    SPARE.with_borrow_mut(Vec::pop).unwrap_or_else(|| Vec::with_capacity(512))
}

/// `head` has been sent.
pub(super) fn spare(mut head: Vec<u8>) {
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
pub(super) struct Http1Out<'a, C> {
    io: &'a C,
    /// The response head, until the first body bytes go out with it.
    head: Vec<u8>,
    write_timeout: Duration,
}

impl<'a, C> Http1Out<'a, C> {
    pub fn to(io: &'a C, write_timeout: Duration) -> Http1Out<'a, C> {
        Http1Out { io, head: Vec::new(), write_timeout }
    }
}

impl<C: AsyncStream> Outlet for Http1Out<'_, C> {
    async fn interim(&mut self, head: &Response<'_, '_>) -> Result<(), Gone> {
        let mut bytes = Vec::with_capacity(256);
        crate::head::interim_head(head, &mut bytes);
        send_bytes(self.io, bytes, self.write_timeout).await.map_err(|_| Gone)
    }

    fn start(&mut self, head: &Head<'_>) -> Result<(), ()> {
        self.head = room();
        crate::head::response_head(head, &mut self.head);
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
        if in_place {
            spare(out);
            let whole = buf.take().expect("buffer");
            let mut empty = send(to, whole, idle.at_once()).await?;
            empty.clear();
            *buf = Some(empty);
        } else {
            send(to, Buf::from_vec(out), idle.at_once()).await?;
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
