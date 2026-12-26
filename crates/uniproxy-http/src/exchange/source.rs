//! Where the body of a response comes from.

use std::io;
use std::pin::pin;

use uniproxy_buf::Buf;
use uniproxy_h1::{BodyKind, Limits};
use uniproxy_h2conn::Fields;
use uniproxy_rt::{self as rt, AsyncStream};

use super::flow::Flow;
use super::opened::Opened;
use super::pieces::Sliced;
use crate::files::Reader;
use crate::io::{BodyError, BodyLimits, Idle, is_full, widen};
use crate::server_conn::ServerConn;

#[derive(Clone, Copy)]
pub(crate) enum Source<'a> {
    Server(&'a ServerConn),
    Files(&'a Reader),
    Opened(&'a Opened<'a>),
    /// Of an answer that somebody else fetches.
    Flow(&'a Flow),
    /// Of a file in pieces.
    Sliced(&'a Sliced),
}

impl Source<'_> {
    /// Whether the server has more to say behind a body whose length it has told: trailers, or that there are none.
    pub fn goes_on(&self) -> bool {
        matches!(self, Source::Server(server) if server.goes_on())
    }

    /// Waits for that.
    pub async fn trailers(&self) -> Fields {
        if let Source::Server(server) = self { server.trailers().await } else { Fields::new() }
    }
}

/// Only to be read.
impl AsyncStream for Source<'_> {
    async fn recv(&self, buf: Buf) -> (io::Result<usize>, Buf) {
        match self {
            Source::Server(server) => server.recv(buf).await,
            Source::Files(body) => body.recv(buf).await,
            // Boxed: few bodies are opened.
            Source::Opened(body) => Box::pin(body.recv(buf)).await,
            Source::Flow(body) => Box::pin(body.recv(buf)).await,
            Source::Sliced(body) => Box::pin(body.recv(buf)).await,
        }
    }

    fn takes_pipes(&self) -> bool {
        matches!(self, Source::Server(server) if server.takes_pipes())
    }

    async fn fill(&self, pipe: &mut uniproxy_rt::Pipe, most: usize) -> io::Result<usize> {
        match self {
            Source::Server(server) => server.fill(pipe, most).await,
            Source::Files(_) | Source::Opened(_) | Source::Flow(_) | Source::Sliced(_) => Err(io::ErrorKind::Unsupported.into()),
        }
    }

    async fn send_all(&self, buf: Buf) -> (io::Result<()>, Buf) {
        (Err(io::ErrorKind::Unsupported.into()), buf)
    }

    async fn shutdown_write(&self) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// Makes sure `buf` holds bytes of `source`, reading for up to `idle`. False at the end of the
/// stream.
pub(crate) async fn fill(source: Source<'_>, buf: &mut Option<Buf>, idle: Idle<'_>) -> Result<bool, BodyError> {
    if !buf.as_ref().expect("buffer").is_empty() {
        return Ok(true);
    }
    if is_full(buf) {
        widen(buf, u64::MAX);
    }
    let mut b = buf.take().expect("buffer");
    b.clear();
    let got = idle.read(pin!(source.recv(b))).await;
    match got {
        Ok((r, b)) => {
            *buf = Some(b);
            r.map(|n| n > 0).map_err(|_| BodyError::Source)
        }
        Err(_) => {
            *buf = Some(rt::buf_pool().get()); // the cancelled read took the old one with it
            Err(BodyError::Timeout)
        }
    }
}

/// Reads a body to its end and gives what is in it to `to`, piece by piece.
pub(crate) async fn read_body(source: Source<'_>, buf: &mut Option<Buf>, kind: BodyKind, limits: &Limits, idle: Idle<'_>, to: &mut impl AsyncFnMut(&[u8]) -> Result<(), BodyError>) -> Result<(), BodyError> {
    match kind {
        BodyKind::None => {}
        BodyKind::Length(mut left) => {
            while left > 0 {
                fill(source, buf, idle).await?.then_some(()).ok_or(BodyError::Source)?;
                let b = buf.as_mut().expect("buffer");
                let n = (b.len() as u64).min(left) as usize;
                left -= n as u64;
                to(&b.as_slice()[..n]).await?;
                b.advance(n);
            }
        }
        BodyKind::Chunked => {
            let mut dec = BodyLimits { framing: limits, max: None, idle, trailers: false }.decoder();
            let mut done = false;
            while !done {
                fill(source, buf, idle).await?.then_some(()).ok_or(BodyError::Source)?;
                let b = buf.as_mut().expect("buffer");
                while !b.is_empty() && !done {
                    let d = dec.decode(b.as_slice()).map_err(BodyError::Framing)?;
                    if let Some(r) = d.data.clone().filter(|r| !r.is_empty()) {
                        to(&b.as_slice()[r]).await?;
                    }
                    b.advance(d.consumed);
                    done = d.done;
                    if d.consumed == 0 {
                        break;
                    }
                }
            }
        }
        BodyKind::UntilClose => {
            while fill(source, buf, idle).await? {
                let b = buf.as_mut().expect("buffer");
                to(b.as_slice()).await?;
                b.advance(b.len());
            }
        }
    }
    Ok(())
}
