//! What the client gets from an exchange.

use std::cell::Cell;
use std::pin::pin;
use std::time::Duration;

use uniproxy_compress::tells_of_the_coding;
use uniproxy_core::pace::{Pace, Way};
use uniproxy_core::pipe::{End, Patience, pipe_at};
use uniproxy_h1::{BodyKind, Response, Status, is_forbidden_trailer, parse_response};
use uniproxy_h2conn::Fields;

use super::extended::{Extended, Tunnel};
use super::{Cut, Stream};
use crate::exchange::{Body, Coding, Gone, Head, Outlet, fill};
use crate::fields::Room;
use crate::head::Digits;
use crate::io::{BodyError, BodyLimits, Idle, Tap, widen};
use crate::reply::Shared;
use crate::server_conn::ServerConn;

pub(super) struct MuxOut<'a, S> {
    stream: S,
    /// The protocol the stream is asked for.
    extended: Option<&'a Extended>,
    /// The response is complete.
    done: bool,
    /// What the client is told when it is not.
    cut: Cut,
    write_timeout: Duration,
}

impl<'a, S: Stream> MuxOut<'a, S> {
    pub fn new(stream: S, extended: Option<&'a Extended>, write_timeout: Duration) -> MuxOut<'a, S> {
        MuxOut { stream, extended, done: false, cut: Cut::Failed, write_timeout }
    }

    /// Ends the stream: a response that was cut is reset, and so is a request whose body nobody
    /// waits for any more (RFC 9113 8.1, RFC 9114 4.1).
    pub fn close(&self) {
        match (self.done, self.stream.inbox().has_ended()) {
            (true, true) => {}
            (true, false) => _ = self.stream.reset(Cut::NotNeeded),
            (false, _) => _ = self.stream.reset(self.cut),
        }
    }

    /// Sends a proxy-generated response whose body may be one that others have too (e.g. a
    /// cached object) rather than appended to `response`.
    pub(super) async fn answer_shared(
        &mut self,
        response: Vec<u8>,
        shared_body: Option<Shared>,
        head_only: bool,
        pace: &Pace,
    ) -> Result<(), Gone> {
        let (mut parsed, limits) = Room::for_own(&response);
        let Ok(Status::Complete { value: resp, head_len }) = parse_response(&response, &limits, parsed.get()) else {
            return Err(Gone);
        };
        if self.extended.is_some() && (200..300).contains(&resp.status) {
            return Err(Gone); // see `start`
        }
        let body = match &shared_body {
            Some(b) => &b[..],
            None => &response[head_len..],
        };
        let end = head_only || body.is_empty();
        let fields = resp.headers.iter().filter(|h| !uniproxy_h1::is_hop_by_hop(h.name)).map(|h| (h.name, h.value));
        self.send_head(resp.status, fields, end).map_err(|()| Gone)?;
        if !end {
            send_data(self.stream, body, true, Idle::from(self.write_timeout).at(pace, Way::Down)).await.map_err(|_| Gone)?;
        }
        self.done = true;
        Ok(())
    }

    fn send_head<'f>(&self, status: u16, fields: impl Iterator<Item = (&'f [u8], &'f [u8])>, end: bool) -> Result<(), ()> {
        let mut all = Fields::with_capacity(16, 512);
        all.push(b":status", Digits::of(status.into()).as_bytes());
        fields.for_each(|(n, v)| all.push_lower(n, v));
        self.stream.send_fields(&all.iter().collect::<Vec<_>>(), end)
    }
}

/// Sends response body bytes as the client takes them. `limit` bounds the wait for it: a client
/// that takes nothing must not hold the server connection behind this.
async fn send_data(stream: impl Stream, mut data: &[u8], end: bool, limit: Idle<'_>) -> Result<(), BodyError> {
    while !data.is_empty() && limit.is_limited() {
        let n = limit.turn(data.len()).await;
        if n == data.len() {
            break;
        }
        send_piece(stream, &data[..n], false, limit).await?;
        data = &data[n..];
    }
    send_piece(stream, data, end, limit).await
}

async fn send_piece(stream: impl Stream, mut data: &[u8], end: bool, limit: Idle<'_>) -> Result<(), BodyError> {
    loop {
        let sent = stream.offer(data, end).ok_or(BodyError::Sink)?;
        if sent == data.len() {
            return Ok(());
        }
        data = &data[sent..];
        limit.write(pin!(stream.inbox().writable.wait())).await.map_err(|_| BodyError::SinkTimeout)?;
    }
}

impl<S: Stream> Outlet for MuxOut<'_, S> {
    async fn interim(&mut self, head: &Response<'_, '_>) -> Result<(), Gone> {
        let mut fields = Vec::with_capacity(head.headers.len());
        crate::head::end_to_end(head, &[], false, |name, value| fields.push((name, value)));
        // (It is only advice: whether the client is there is seen when the answer comes.)
        let _ = self.send_head(head.status, fields.into_iter(), false);
        Ok(())
    }

    async fn early_hints(&mut self, groups: &[Vec<(Vec<u8>, Vec<u8>)>]) -> Result<(), Gone> {
        for group in groups {
            let fields = group.iter().map(|(n, v)| (n.as_slice(), v.as_slice()));
            // Interim HEADERS carry no end of stream: the answer follows them.
            self.send_head(103, fields, false).map_err(|_| Gone)?;
        }
        Ok(())
    }

    fn start(&mut self, head: &Head<'_>) -> Result<(), ()> {
        let status = head.resp.status;
        let opens = match self.extended {
            Some(e) if head.upgrade && e.is_answered_by(head.resp.headers) => true,
            // For the client any 2xx is the connection it asked for.
            Some(_) if head.upgrade || (200..300).contains(&status) => return Err(()),
            _ => false,
        };
        let length = match head.body {
            BodyKind::Length(n) => Some(Digits::of(n)),
            _ => None,
        };
        let length = length.as_ref().map(Digits::as_bytes).or(head.keep_length).filter(|_| !opens);
        let mut fields = Vec::with_capacity(head.resp.headers.len() + 4);
        head.fields(false, |n, v| fields.push((n, v)));
        let shown = fields.into_iter().filter(|(n, _)| !(opens && n.eq_ignore_ascii_case(b"sec-websocket-accept")));
        let end = !opens && !head.goes_on && matches!(head.body, BodyKind::None | BodyKind::Length(0));
        self.send_head(if opens { 200 } else { status }, shown.chain(length.map(|l| (&b"content-length"[..], l))), end)?;
        self.done = end;
        Ok(())
    }

    async fn relay(&mut self, body: Body<'_>) -> Result<(), BodyError> {
        if self.done {
            return Ok(());
        }
        let Body { source, buf, kind, limits, idle, coding, tap, trailers: _, sent } = body;
        let how = BodyLimits { framing: limits, max: None, idle, trailers: true };
        // A stream without a length is passed on as it comes, not when the encoder is full.
        let flush = matches!(kind, BodyKind::Chunked | BodyKind::UntilClose);
        let mut out = Outflow { stream: self.stream, coding, tap, flush, idle, sent };
        match kind {
            BodyKind::Length(mut left) => {
                let mut has_ended = false;
                while left > 0 {
                    widen(buf, left);
                    fill(source, buf, idle).await?.then_some(()).ok_or(BodyError::Source)?;
                    let b = buf.as_mut().expect("buffer");
                    let n = (b.len() as u64).min(left) as usize;
                    left -= n as u64;
                    has_ended = left == 0 && !source.goes_on();
                    out.push(&b.as_slice()[..n], has_ended).await?;
                    b.advance(n);
                }
                if !has_ended {
                    // Also a head that was not the end needs one. (All that was announced is here: a server that says
                    // nothing more has nothing more to say.)
                    let trailers = match source.goes_on() {
                        true => idle.read(Box::pin(source.trailers()).as_mut()).await.unwrap_or_default(),
                        false => Fields::new(),
                    };
                    out.finish(trailers.iter()).await?;
                }
            }
            BodyKind::Chunked => {
                let mut dec = how.decoder();
                let mut done = false;
                while !done {
                    fill(source, buf, idle).await?.then_some(()).ok_or(BodyError::Source)?;
                    let b = buf.as_mut().expect("buffer");
                    while !b.is_empty() && !done {
                        let d = dec.decode(b.as_slice()).map_err(BodyError::Framing)?;
                        if let Some(r) = d.data.clone().filter(|r| !r.is_empty()) {
                            out.push(&b.as_slice()[r], false).await?;
                        }
                        b.advance(d.consumed);
                        done = d.done;
                        if d.consumed == 0 {
                            break;
                        }
                    }
                }
                out.finish(dec.trailers().map(|h| (h.name, h.value))).await?;
            }
            BodyKind::UntilClose => {
                while fill(source, buf, idle).await? {
                    let b = buf.as_mut().expect("buffer");
                    out.push(b.as_slice(), false).await?;
                    b.advance(b.len());
                }
                out.push(&[], true).await?;
            }
            BodyKind::None => out.push(&[], true).await?,
        }
        self.done = true;
        Ok(())
    }

    async fn tunnel(&mut self, server: &ServerConn, early: &[u8], patience: Patience, pace: &Pace, count: &dyn Fn(Way, u64)) {
        self.cut = Cut::Cancelled; // as a connection that is reset (RFC 8441 5, RFC 9220 3)
        if !early.is_empty() {
            if send_data(self.stream, early, false, patience.client.into()).await.is_err() {
                return;
            }
            count(Way::Down, early.len() as u64);
        }
        let moved = pipe_at(&Tunnel::new(self.stream), server, patience, pace, count).await;
        self.done = moved.end == End::Closed;
    }

    fn refuse(&mut self) -> bool {
        self.stream.reset(Cut::Refused)
    }

    async fn answer(&mut self, response: Vec<u8>, head_only: bool, pace: &Pace) -> Result<(), Gone> {
        self.answer_shared(response, None, head_only, pace).await
    }
}

/// A response body on its way to the client: through the encoder, past the cache, into the
/// stream.
struct Outflow<'w, S> {
    stream: S,
    coding: Option<&'w mut Coding>,
    tap: Tap<'w>,
    flush: bool,
    idle: Idle<'w>,
    sent: &'w Cell<u64>,
}

impl<S: Stream> Outflow<'_, S> {
    /// Ends the body with those of `trailers` that may be passed on. (A checksum may not if the bytes are others now.)
    async fn finish(&mut self, trailers: impl Iterator<Item = (&[u8], &[u8])>) -> Result<(), BodyError> {
        let is_coded = self.coding.is_some();
        if let Some(c) = &mut self.coding {
            let mut rest = Vec::new();
            c.finish(&mut rest).map_err(|_| BodyError::Source)?;
            self.coding = None;
            self.push(&rest, false).await?;
        }
        let mut fields = Fields::new();
        trailers.filter(|(n, _)| !(is_forbidden_trailer(n) || is_coded && tells_of_the_coding(n))).for_each(|(n, v)| fields.push_lower(n, v));
        if fields.is_empty() {
            return send_data(self.stream, &[], true, self.idle).await;
        }
        self.stream.send_fields(&fields.iter().collect::<Vec<_>>(), true).map_err(|()| BodyError::Sink)
    }

    async fn push(&mut self, data: &[u8], end: bool) -> Result<(), BodyError> {
        let coded = match &mut self.coding {
            None => None,
            Some(c) => {
                let mut out = Vec::new();
                let mut r = c.encode(data, &mut out);
                if r.is_ok() && end {
                    r = c.finish(&mut out);
                } else if r.is_ok() && self.flush {
                    r = c.flush(&mut out);
                }
                r.map_err(|_| BodyError::Source)?;
                Some(out)
            }
        };
        let data = coded.as_deref().unwrap_or(data);
        if data.is_empty() && !end {
            return Ok(()); // the encoder keeps it for later
        }
        if let Some(t) = &mut self.tap {
            t(data);
        }
        send_data(self.stream, data, end, self.idle).await?;
        self.sent.set(self.sent.get() + data.len() as u64);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::rc::Rc;

    use uniproxy_config::model::HeaderRules;
    use uniproxy_h1::{Limits, Version};
    use uniproxy_rt as rt;

    use super::*;
    use crate::exchange::Source;
    use crate::files::{Content as FileContent, Reader};
    use crate::mux::Inbox;

    #[derive(Default)]
    struct MockStream {
        inbox: Inbox,
        heads: RefCell<Vec<bool>>,
        chunks: RefCell<Vec<(Vec<u8>, bool)>>,
        resets: RefCell<Vec<Cut>>,
    }

    impl Stream for &MockStream {
        fn inbox(&self) -> &Inbox {
            &self.inbox
        }
        fn consumed(&self, _: usize) {}
        fn send_fields(&self, _: &[(&[u8], &[u8])], end: bool) -> Result<(), ()> {
            self.heads.borrow_mut().push(end);
            Ok(())
        }
        fn offer(&self, data: &[u8], end: bool) -> Option<usize> {
            self.chunks.borrow_mut().push((data.to_vec(), end));
            Some(data.len())
        }
        fn reset(&self, why: Cut) -> bool {
            self.resets.borrow_mut().push(why);
            true
        }
    }

    #[test]
    fn zero_length_body_after_chunked_head_ends_stream() {
        rt::block_on(async {
            let stream = MockStream::default();
            stream.inbox.end();
            let mut out = MuxOut::new(&stream, None, Duration::from_secs(1));
            let rules = HeaderRules::default();
            let resp = Response { version: Version::Http11, status: 200, reason: b"OK", headers: &[] };
            let head = Head {
                resp,
                rules: [&rules, &rules],
                body: BodyKind::Chunked,
                keep_length: None,
                close: false,
                upgrade: false,
                alt_svc: None,
                varies: false,
                goes_on: false,
            };
            out.start(&head).unwrap();
            assert_eq!(*stream.heads.borrow(), [false]);

            let reader = Reader::new(FileContent::Memory(Rc::from([])), &uniproxy_files::Content::Nothing);
            let mut buf = Some(rt::buf_pool().get());
            let limits = Limits::default();
            let sent = Cell::new(0);
            let body = Body {
                source: Source::Files(&reader),
                buf: &mut buf,
                kind: BodyKind::Length(0),
                limits: &limits,
                idle: Duration::from_secs(1).into(),
                coding: None,
                tap: None,
                trailers: true,
                sent: &sent,
            };
            out.relay(body).await.unwrap();
            out.close();

            assert!(
                stream.chunks.borrow().iter().any(|(_, end)| *end),
                "END_STREAM was never sent for a zero-length body after a non-final head"
            );
            assert!(stream.resets.borrow().is_empty());
        });
    }
}
