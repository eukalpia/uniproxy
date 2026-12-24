//! Extended CONNECT (RFC 8441, RFC 9220): a client opens a stream for another protocol, such as
//! WebSocket. For the rules, the log and the servers it is what HTTP/1.1 has for the same purpose:
//! a `GET` with `Upgrade`. The server's 101 is a 200 for the client, and the stream is the
//! connection.

use std::cell::{Cell, RefCell};
use std::io;

use uniproxy_buf::Buf;
use uniproxy_h1::Header;
use uniproxy_h2conn::Fields;
use uniproxy_rt::AsyncStream;

use super::Stream;
use crate::websocket;

const KEY: &[u8] = b"sec-websocket-key";

/// The protocol a client asks for.
pub(super) struct Extended {
    protocol: Vec<u8>,
    /// The key that WebSocket has over HTTP/1.1 only.
    key: Option<String>,
}

impl Extended {
    pub fn new(protocol: Vec<u8>) -> Extended {
        let key = protocol.eq_ignore_ascii_case(b"websocket").then(websocket::new_key);
        Extended { protocol, key }
    }

    /// Whether [`Extended::ask`] says the field `name` itself.
    pub fn replaces(&self, name: &[u8]) -> bool {
        self.key.is_some() && name == KEY
    }

    /// Adds what makes the fields of the request those of HTTP/1.1.
    pub fn ask(&self, fields: &mut Fields) {
        fields.push(b"connection", b"upgrade");
        fields.push(b"upgrade", &self.protocol);
        if let Some(key) = &self.key {
            fields.push(KEY, key.as_bytes());
        }
    }

    /// Whether a 101 with these fields answers this request.
    pub fn is_answered_by(&self, headers: &[Header<'_>]) -> bool {
        self.key.as_ref().is_none_or(|key| {
            let accept = websocket::accept_of(key);
            headers.iter().any(|h| h.name.eq_ignore_ascii_case(b"sec-websocket-accept") && h.value == accept.as_bytes())
        })
    }
}

/// A stream as the connection of the protocol it was opened for.
pub(super) struct Tunnel<S> {
    stream: S,
    /// A piece that had no room in the buffer of the reader, and how much of it is done.
    rest: RefCell<Vec<u8>>,
    done: Cell<usize>,
}

impl<S: Stream> Tunnel<S> {
    pub fn new(stream: S) -> Tunnel<S> {
        Tunnel { stream, rest: RefCell::default(), done: Cell::new(0) }
    }

    /// Fills `buf` with what is here.
    fn take(&self, buf: &mut Buf) -> usize {
        let before = buf.len();
        let mut rest = self.rest.borrow_mut();
        while !buf.spare_mut().is_empty() {
            if self.done.get() == rest.len() {
                let Some(piece) = self.stream.inbox().pop() else { break };
                *rest = piece;
                self.done.set(0);
            }
            self.done.set(self.done.get() + buf.append(&rest[self.done.get()..]));
        }
        let n = buf.len() - before;
        self.stream.consumed(n);
        n
    }

    async fn send(&self, mut data: &[u8], end: bool) -> io::Result<()> {
        loop {
            let sent = self.stream.offer(data, end).ok_or(io::ErrorKind::BrokenPipe)?;
            if sent == data.len() {
                return Ok(());
            }
            data = &data[sent..];
            self.stream.inbox().writable.wait().await;
        }
    }
}

/// Without time limits: `pipe_at` has them.
impl<S: Stream> AsyncStream for Tunnel<S> {
    async fn recv(&self, mut buf: Buf) -> (io::Result<usize>, Buf) {
        let inbox = self.stream.inbox();
        loop {
            let n = self.take(&mut buf);
            if n > 0 || inbox.has_ended() {
                return (Ok(n), buf);
            }
            inbox.arrived.wait().await;
        }
    }

    async fn send_all(&self, buf: Buf) -> (io::Result<()>, Buf) {
        (self.send(buf.as_slice(), false).await, buf)
    }

    async fn shutdown_write(&self) -> io::Result<()> {
        self.send(&[], true).await
    }
}
