//! One type for "a connection the proxy moves bytes through", plain or TLS.

use std::io;

use uniproxy_buf::Buf;
use uniproxy_rt::file::File;
use uniproxy_rt::{AsyncStream, Leaving, TcpStream};

use crate::client::TlsClientStream;
use crate::server::TlsStream;

/// A plain TCP connection, a server-side TLS connection, or a client-side TLS connection, with
/// the same three operations for each. Lets the proxy code stay the same for TLS and non-TLS
/// listeners and backends.
pub enum Conn {
    Plain(TcpStream),
    /// Accepted (server-side) TLS, e.g. a client connection on a TLS frontend.
    Tls(TlsStream),
    /// Originated (client-side) TLS, e.g. a connection to a TLS backend.
    TlsClient(TlsClientStream),
}

impl Conn {
    /// Same contract as [`TcpStream::recv`].
    pub async fn recv(&self, buf: Buf) -> (io::Result<usize>, Buf) {
        match self {
            Conn::Plain(s) => s.recv(buf).await,
            Conn::Tls(s) => s.recv(buf).await,
            Conn::TlsClient(s) => s.recv(buf).await,
        }
    }

    /// Same contract as [`TcpStream::send_all`].
    pub async fn send_all(&self, buf: Buf) -> (io::Result<()>, Buf) {
        match self {
            Conn::Plain(s) => s.send_all(buf).await,
            Conn::Tls(s) => s.send_all(buf).await,
            Conn::TlsClient(s) => s.send_all(buf).await,
        }
    }

    /// Half-close: the peer sees end of stream. For TLS this sends close_notify first.
    ///
    /// Async unlike [`TcpStream::shutdown_write`] because the TLS close_notify has to be
    /// written to the socket before the FIN.
    pub async fn shutdown_write(&self) -> io::Result<()> {
        match self {
            Conn::Plain(s) => s.shutdown_write(),
            Conn::Tls(s) => s.shutdown_write().await,
            Conn::TlsClient(s) => s.shutdown_write().await,
        }
    }
}

impl AsyncStream for Conn {
    async fn recv(&self, buf: Buf) -> (io::Result<usize>, Buf) {
        Conn::recv(self, buf).await
    }
    async fn send_all(&self, buf: Buf) -> (io::Result<()>, Buf) {
        Conn::send_all(self, buf).await
    }
    async fn shutdown_write(&self) -> io::Result<()> {
        Conn::shutdown_write(self).await
    }
    async fn send_parts(&self, parts: [&[u8]; 2]) -> io::Result<usize> {
        match self {
            Conn::Plain(s) => s.send_parts(parts).await,
            Conn::Tls(s) => s.send_parts(parts).await,
            Conn::TlsClient(s) => s.send_parts(parts).await,
        }
    }
    async fn send_file(&self, head: &[u8], file: &File, at: u64, most: usize) -> io::Result<usize> {
        match self {
            Conn::Plain(s) => s.send_file(head, file, at, most).await,
            // The kernel does not encrypt for us.
            Conn::Tls(_) | Conn::TlsClient(_) => Err(io::ErrorKind::Unsupported.into()),
        }
    }
    fn as_tcp(&self) -> Option<&TcpStream> {
        match self {
            Conn::Plain(s) => Some(s),
            Conn::Tls(_) | Conn::TlsClient(_) => None,
        }
    }
    fn leaving(&self) -> Leaving {
        match self {
            Conn::Plain(s) => s.leaving(),
            Conn::Tls(s) => s.leaving(),
            Conn::TlsClient(s) => s.leaving(),
        }
    }
}

impl From<TcpStream> for Conn {
    fn from(s: TcpStream) -> Conn {
        Conn::Plain(s)
    }
}

impl From<TlsStream> for Conn {
    fn from(s: TlsStream) -> Conn {
        Conn::Tls(s)
    }
}

impl From<TlsClientStream> for Conn {
    fn from(s: TlsClientStream) -> Conn {
        Conn::TlsClient(s)
    }
}
