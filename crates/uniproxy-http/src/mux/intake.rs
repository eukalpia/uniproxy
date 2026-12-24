//! What the client sends for an exchange.

use std::cell::Cell;
use std::pin::pin;

use uniproxy_buf::Buf;
use uniproxy_h1::{BodyKind, Limits};

use super::Stream;
use crate::decide::Plan;
use crate::exchange::{Inlined, Intake};
use crate::io::{BodyError, BodyLimits, Idle, last_chunk, send};
use crate::server_conn::ServerConn;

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
            if let Some(piece) = inbox.pop() {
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

    async fn send_body(
        &mut self,
        server: &ServerConn,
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
            let trailers = if how.trailers { self.stream.inbox().take_trailers() } else { Vec::new() };
            let mut last = Vec::new();
            last_chunk(trailers.iter().map(|(n, v)| (n.as_slice(), v.as_slice())), &mut last);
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
