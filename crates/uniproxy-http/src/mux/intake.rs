//! What the client sends for an exchange.

use std::cell::Cell;
use std::pin::pin;

use uniproxy_buf::Buf;
use uniproxy_h1::{BodyKind, Limits};
use uniproxy_h2conn::Fields;
use uniproxy_rt::AsyncStream;

use super::Stream;
use crate::decide::Plan;
use crate::exchange::{Inlined, Intake};
use crate::io::{BodyError, BodyLimits, Idle, last_chunk, send};

pub(super) struct MuxIn<S> {
    pub stream: S,
    /// It asks for another protocol, and what it sends is for that one.
    pub extended: bool,
}

impl<S: Stream> MuxIn<S> {
    /// The next piece of the request body; `None` at its end. Report it with
    /// [`Stream::consumed`] when it is on its way to the server.
    async fn next_piece(&self, idle: Idle<'_>) -> Result<Option<Vec<u8>>, BodyError> {
        let inbox = self.stream.inbox();
        loop {
            if let Some(piece) = inbox.pop_for_send() {
                return Ok(Some(piece));
            }
            if inbox.has_ended() {
                return Ok(None);
            }
            idle.read(pin!(inbox.arrived.wait())).await.map_err(|_| BodyError::Timeout)?;
        }
    }
}

impl<S: Stream> Intake for MuxIn<S> {
    fn check(&self, plan: &Plan, _: &Limits) -> Result<(), u16> {
        // (Framing is the connection's business.) A protocol that no server gets to see: an
        // answer to the plain request would be taken for that protocol's connection.
        if self.extended && !plan.upgrade { Err(501) } else { Ok(()) }
    }

    fn inline_body(&mut self, body: BodyKind, most: usize, head: &mut Vec<u8>) -> Inlined {
        let inbox = self.stream.inbox();
        if self.extended {
            return Inlined { sent: 0, whole: true };
        }
        // Without a length, a body that is not here to its end waits for `send_body`; so do
        // trailers, which not every server gets.
        let all = inbox.has_ended() && inbox.waiting() <= most && !inbox.has_trailers();
        if body == BodyKind::Chunked && !all {
            return Inlined { sent: 0, whole: false };
        }
        let mut sent = 0;
        while inbox.waiting() > 0 && sent < most
            && let Some(piece) = inbox.pop()
        {
            match body {
                BodyKind::Chunked => chunk(&piece, head),
                _ => head.extend_from_slice(&piece),
            }
            self.stream.consumed(piece.len());
            sent += piece.len();
        }
        if body == BodyKind::Chunked {
            last_chunk(std::iter::empty(), head);
        }
        Inlined { sent: sent as u64, whole: inbox.has_ended() && inbox.waiting() == 0 }
    }

    async fn send_body<T: AsyncStream>(
        &mut self,
        server: &T,
        body: BodyKind,
        sent: u64,
        how: &BodyLimits<'_>,
        arrived: &Cell<u64>,
    ) -> Result<(), BodyError> {
        let mut total = sent;
        while let Some(piece) = self.next_piece(how.idle).await? {
            let n = piece.len();
            total += n as u64;
            arrived.set(total - sent);
            if how.max.is_some_and(|m| total > m) {
                return Err(BodyError::TooLarge);
            }
            let framed = match body {
                BodyKind::Chunked => {
                    let mut f = Vec::with_capacity(n + 16);
                    chunk(&piece, &mut f);
                    f
                }
                _ => piece,
            };
            send(server, Buf::from_vec(framed), how.idle).await?;
            self.stream.consumed(n);
        }
        if body == BodyKind::Chunked {
            let trailers = if how.trailers { self.stream.inbox().take_trailers() } else { Fields::new() };
            let mut last = Vec::new();
            last_chunk(trailers.iter(), &mut last);
            send(server, Buf::from_vec(last), how.idle).await?;
        }
        Ok(())
    }
}

/// `data` as one chunk of a chunked body.
fn chunk(data: &[u8], out: &mut Vec<u8>) {
    out.extend_from_slice(format!("{:x}\r\n", data.len()).as_bytes());
    out.extend_from_slice(data);
    out.extend_from_slice(b"\r\n");
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::io;
    use std::time::Duration;

    use uniproxy_rt as rt;

    use super::*;
    use crate::mux::{Cut, Inbox};

    #[derive(Clone, Copy)]
    struct MemStream<'a>(&'a Inbox);

    impl Stream for MemStream<'_> {
        fn inbox(&self) -> &Inbox {
            self.0
        }
        fn consumed(&self, n: usize) {
            self.0.repay(n);
        }
        fn send_fields(&self, _: &[(&[u8], &[u8])], _: bool) -> Result<(), ()> {
            Ok(())
        }
        fn offer(&self, data: &[u8], _: bool) -> Option<usize> {
            Some(data.len())
        }
        fn reset(&self, _: Cut) -> bool {
            true
        }
    }

    struct CountingSink {
        writes: Cell<usize>,
        received: RefCell<Vec<u8>>,
    }

    impl AsyncStream for CountingSink {
        async fn recv(&self, buf: Buf) -> (io::Result<usize>, Buf) {
            (Ok(0), buf)
        }
        async fn send_all(&self, buf: Buf) -> (io::Result<()>, Buf) {
            self.writes.set(self.writes.get() + 1);
            self.received.borrow_mut().extend_from_slice(buf.as_slice());
            (Ok(()), buf)
        }
        async fn shutdown_write(&self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn send_body_batches_small_queued_pieces() {
        rt::block_on(async {
            let inbox = Inbox::default();
            // Mix a 1-byte piece followed by 16 KiB pieces and another 1-byte burst.
            for _ in 0..65_535 {
                inbox.push(vec![b'a'], false);
            }
            inbox.push(Vec::new(), true);

            let sink = CountingSink { writes: Cell::new(0), received: RefCell::new(Vec::new()) };
            let mut intake = MuxIn { stream: MemStream(&inbox), extended: false };
            let limits = Limits::default();
            let how = BodyLimits { framing: &limits, max: None, idle: Idle::from(Duration::from_secs(5)), trailers: false };
            let arrived = Cell::new(0);
            intake.send_body(&sink, BodyKind::Length(65_535), 0, &how, &arrived).await.unwrap();

            assert_eq!(sink.received.borrow().len(), 65_535);
            assert!(sink.writes.get() <= 5, "expected at most 5 writes, got {}", sink.writes.get());
        });
    }
}
