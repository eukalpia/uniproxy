//! Where the body of a response comes from.

use std::io;

use uniproxy_buf::Buf;
use uniproxy_rt::AsyncStream;

use crate::files::Reader;
use crate::server_conn::ServerConn;

#[derive(Clone, Copy)]
pub(crate) enum Source<'a> {
    Server(&'a ServerConn),
    Files(&'a Reader),
}

/// Only to be read.
impl AsyncStream for Source<'_> {
    async fn recv(&self, buf: Buf) -> (io::Result<usize>, Buf) {
        match self {
            Source::Server(server) => server.recv(buf).await,
            Source::Files(body) => body.recv(buf).await,
        }
    }

    async fn send_all(&self, buf: Buf) -> (io::Result<()>, Buf) {
        (Err(io::ErrorKind::Unsupported.into()), buf)
    }

    async fn shutdown_write(&self) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }
}
