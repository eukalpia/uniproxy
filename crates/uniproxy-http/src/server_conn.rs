//! A connection to a server for one request, whatever protocol is underneath.

use std::cell::Cell;
use std::io;

use uniproxy_buf::Buf;
use uniproxy_core::upstream::Upstream;
use uniproxy_h2conn::Fields;
use uniproxy_rt::{self as rt, AsyncStream};

use crate::ctx::Usage;
use crate::{fastcgi, h2};

/// What an exchange talks HTTP/1 to.
pub(crate) struct ServerConn {
    wire: Wire,
    /// Bytes to the server and from it, that nobody has [taken](Self::take_moved) yet.
    moved: Cell<(u64, u64)>,
}

enum Wire {
    /// A connection of its own.
    Http1(Upstream),
    /// A stream of a shared HTTP/2 connection.
    Http2(Box<h2::Call>),
    /// A connection of its own to a FastCGI application.
    Fastcgi(Box<fastcgi::Call>),
}

/// The server has not looked at the request: it can be sent again, whatever it is.
#[derive(Debug)]
pub(crate) struct Refusal;

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the server did not take the request")
    }
}

impl std::error::Error for Refusal {}

/// Whether `e` says that the server has not looked at the request.
pub(crate) fn is_refusal(e: &io::Error) -> bool {
    e.get_ref().is_some_and(|e| e.is::<Refusal>())
}

impl ServerConn {
    pub fn http1(conn: Upstream) -> ServerConn {
        ServerConn { wire: Wire::Http1(conn), moved: Cell::default() }
    }

    pub fn http2(call: Box<h2::Call>) -> ServerConn {
        ServerConn { wire: Wire::Http2(call), moved: Cell::default() }
    }

    pub fn fastcgi(call: fastcgi::Call) -> ServerConn {
        ServerConn { wire: Wire::Fastcgi(Box::new(call)), moved: Cell::default() }
    }

    pub fn is_http2(&self) -> bool {
        matches!(self.wire, Wire::Http2(_))
    }

    /// After the request could not be sent: the status for the client, if the server cannot be asked this at all. (Its
    /// limits for a head are too low, or its protocol has no room for it.) The server is not to blame then.
    pub fn cannot_ask(&self) -> Option<u16> {
        match &self.wire {
            Wire::Http1(_) => None,
            Wire::Http2(call) => (!call.is_asked()).then_some(431),
            Wire::Fastcgi(call) => call.cannot_ask(),
        }
    }

    /// Whether the answer has no end but that of the connection, though it does not say so (uwsgi, SCGI).
    pub fn ends_unsaid(&self) -> bool {
        matches!(&self.wire, Wire::Fastcgi(call) if call.ends_unsaid())
    }

    /// Whether the message goes on for a server of HTTP/2, though its body may be here: trailers can come behind a body
    /// whose length was told.
    pub fn goes_on(&self) -> bool {
        matches!(&self.wire, Wire::Http2(call) if call.goes_on())
    }

    /// Waits for the end of the message, and gives its trailers.
    pub async fn trailers(&self) -> Fields {
        if let Wire::Http2(call) = &self.wire { call.trailers().await } else { Fields::new() }
    }

    /// Whether the server has got the request already, all `len` bytes of it: they went with the first message of TLS.
    pub fn has_got(&self, len: usize) -> bool {
        let Wire::Http1(conn) = &self.wire else { return false };
        let has_got = conn.take_said();
        if has_got {
            let (up, down) = self.moved.get();
            self.moved.set((up + len as u64, down));
        }
        has_got
    }

    /// How many streams the connection may have, if it is HTTP/2.
    pub fn http2_streams(&self) -> Option<u32> {
        match &self.wire {
            Wire::Http2(call) => Some(call.streams_limit()),
            Wire::Http1(_) | Wire::Fastcgi(_) => None,
        }
    }

    /// With one request at a time nothing goes on after the first glitch.
    pub fn usage(&self) -> Usage {
        match &self.wire {
            Wire::Http2(call) => call.usage(),
            Wire::Http1(conn) => Usage { stream: conn.ended_requests().saturating_add(1), streams: 1, glitches: 0 },
            Wire::Fastcgi(_) => Usage { stream: 1, streams: 1, glitches: 0 },
        }
    }

    /// The code that the server has broken off the request with, if it did (HTTP/2).
    pub fn reset_code(&self) -> Option<u64> {
        match &self.wire {
            Wire::Http2(call) => call.reset_code(),
            Wire::Http1(_) | Wire::Fastcgi(_) => None,
        }
    }

    /// The connection for another request, unless it is a shared one or cannot take any.
    pub fn into_idle(self) -> Option<Upstream> {
        match self.wire {
            Wire::Http1(conn) => Some(conn),
            Wire::Http2(_) => None,
            Wire::Fastcgi(call) => call.into_idle(),
        }
    }

    /// The bytes to the server and from it since the last time, as HTTP/1 has them.
    pub fn take_moved(&self) -> (u64, u64) {
        self.moved.take()
    }

    /// The connection underneath, for what rules and logs say about it.
    pub fn transport(&self) -> &Upstream {
        match &self.wire {
            Wire::Http1(u) => u,
            Wire::Http2(c) => c.transport(),
            Wire::Fastcgi(c) => c.transport(),
        }
    }

    /// Whether the server gets the trailers of a request. HTTP/1 servers do not: too many of
    /// them merge trailers into the head. FastCGI has none.
    pub fn takes_trailers(&self) -> bool {
        self.is_http2()
    }
}

impl AsyncStream for ServerConn {
    async fn recv(&self, buf: Buf) -> (io::Result<usize>, Buf) {
        let (got, buf) = match &self.wire {
            Wire::Http1(u) => u.recv(buf).await,
            Wire::Http2(c) => c.recv(buf).await,
            Wire::Fastcgi(c) => c.recv(buf).await,
        };
        if let Ok(n) = got {
            let (up, down) = self.moved.get();
            self.moved.set((up, down + n as u64));
        }
        (got, buf)
    }

    async fn send_all(&self, buf: Buf) -> (io::Result<()>, Buf) {
        let n = buf.len() as u64;
        let (done, buf) = match &self.wire {
            Wire::Http1(u) => u.send_all(buf).await,
            Wire::Http2(c) => c.send_all(buf).await,
            Wire::Fastcgi(c) => c.send_all(buf).await,
        };
        if done.is_ok() {
            let (up, down) = self.moved.get();
            self.moved.set((up + n, down));
        }
        (done, buf)
    }

    async fn shutdown_write(&self) -> io::Result<()> {
        match &self.wire {
            Wire::Http1(u) => u.shutdown_write().await,
            Wire::Http2(c) => c.shutdown_write().await,
            Wire::Fastcgi(c) => c.shutdown_write().await,
        }
    }

    fn post(&self, buf: Buf) -> Result<(), Buf> {
        let Wire::Http1(u) = &self.wire else { return Err(buf) };
        let n = buf.len() as u64;
        u.post(buf)?;
        let (up, down) = self.moved.get();
        self.moved.set((up + n, down));
        Ok(())
    }

    fn has_posted(&self) -> bool {
        matches!(&self.wire, Wire::Http1(u) if u.has_posted())
    }

    fn as_tcp(&self) -> Option<&rt::TcpStream> {
        match &self.wire {
            Wire::Http1(u) => u.as_tcp(),
            Wire::Http2(_) | Wire::Fastcgi(_) => None,
        }
    }

    fn is_cut(&self) -> bool {
        matches!(&self.wire, Wire::Http1(u) if u.is_cut())
    }

    fn takes_pipes(&self) -> bool {
        matches!(&self.wire, Wire::Http1(u) if u.takes_pipes())
    }

    async fn fill(&self, pipe: &mut rt::Pipe, most: usize) -> io::Result<usize> {
        let Wire::Http1(u) = &self.wire else { return Err(io::ErrorKind::Unsupported.into()) };
        let n = u.fill(pipe, most).await?;
        let (up, down) = self.moved.get();
        self.moved.set((up, down + n as u64));
        Ok(n)
    }

    async fn drain(&self, pipe: &mut rt::Pipe) -> io::Result<usize> {
        let Wire::Http1(u) = &self.wire else { return Err(io::ErrorKind::Unsupported.into()) };
        let n = u.drain(pipe).await?;
        let (up, down) = self.moved.get();
        self.moved.set((up + n as u64, down));
        Ok(n)
    }
}
