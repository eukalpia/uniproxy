//! Where the body of a response comes from.

use std::io;

use uniproxy_buf::Buf;
use uniproxy_rt::AsyncStream;

use super::opened::Opened;
use crate::files::Reader;
use crate::server_conn::ServerConn;

#[derive(Clone, Copy)]
pub(crate) enum Source<'a> {
    Server(&'a ServerConn),
    Files(&'a Reader),
    Opened(&'a Opened<'a>),
}

/// Only to be read.
impl AsyncStream for Source<'_> {
    async fn recv(&self, buf: Buf) -> (io::Result<usize>, Buf) {
        match self {
            Source::Server(server) => server.recv(buf).await,
            Source::Files(body) => body.recv(buf).await,
            // Boxed: few bodies are opened.
            Source::Opened(body) => Box::pin(body.recv(buf)).await,
        }
    }

    fn takes_pipes(&self) -> bool {
        matches!(self, Source::Server(server) if server.takes_pipes())
    }

    async fn fill(&self, pipe: &mut uniproxy_rt::Pipe, most: usize) -> io::Result<usize> {
        match self {
            Source::Server(server) => server.fill(pipe, most).await,
            Source::Files(_) | Source::Opened(_) => Err(io::ErrorKind::Unsupported.into()),
        }
    }

    async fn send_all(&self, buf: Buf) -> (io::Result<()>, Buf) {
        (Err(io::ErrorKind::Unsupported.into()), buf)
    }

    async fn shutdown_write(&self) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }
}
