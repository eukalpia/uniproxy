//! A connection to a server for one request, whatever protocol is underneath.

use std::io;

use uniproxy_buf::Buf;
use uniproxy_core::upstream::Upstream;
use uniproxy_rt::AsyncStream;

use crate::h2::Call;

/// What an exchange talks HTTP/1 to.
pub(crate) enum ServerConn {
    /// A connection of its own.
    Http1(Upstream),
    /// A stream of a shared HTTP/2 connection.
    Http2(Box<Call>),
}

impl ServerConn {
    /// The connection underneath, for what rules and logs say about it.
    pub fn transport(&self) -> &Upstream {
        match self {
            ServerConn::Http1(u) => u,
            ServerConn::Http2(c) => c.transport(),
        }
    }

    /// Whether the server gets the trailers of a request. HTTP/1 servers do not: too many of
    /// them merge trailers into the head.
    pub fn takes_trailers(&self) -> bool {
        matches!(self, ServerConn::Http2(_))
    }
}

impl AsyncStream for ServerConn {
    async fn recv(&self, buf: Buf) -> (io::Result<usize>, Buf) {
        match self {
            ServerConn::Http1(u) => u.recv(buf).await,
            ServerConn::Http2(c) => c.recv(buf).await,
        }
    }

    async fn send_all(&self, buf: Buf) -> (io::Result<()>, Buf) {
        match self {
            ServerConn::Http1(u) => u.send_all(buf).await,
            ServerConn::Http2(c) => c.send_all(buf).await,
        }
    }

    async fn shutdown_write(&self) -> io::Result<()> {
        match self {
            ServerConn::Http1(u) => u.shutdown_write().await,
            ServerConn::Http2(c) => c.shutdown_write().await,
        }
    }
}
