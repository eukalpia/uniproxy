//! The beginning of the body of a response, for rules that look at it before any of it goes on.

use std::time::Duration;

use uniproxy_buf::Buf;
use uniproxy_h1::{BodyKind, Limits};
use uniproxy_rt as rt;

use super::Source;
use super::opened::{Opened, Raw};
use super::recode::Recoder;
use crate::io::{BodyError, peek_body};
use crate::server_conn::ServerConn;

/// Where the body comes from, and what has come of it. All of that is still to go to the client.
pub(super) struct Ahead<'a> {
    server: &'a ServerConn,
    pub opened: Option<Box<Opened<'a>>>,
    kind: BodyKind,
    pub buf: Option<Buf>,
    limits: Limits,
    /// What the rules see.
    seen: Vec<u8>,
}

impl<'a> Ahead<'a> {
    /// `rest`: what has come behind the head. `kind`: the framing of the server, which is another one if
    /// `recoder` opens the body.
    pub fn new(server: &'a ServerConn, rest: &[u8], kind: BodyKind, recoder: Option<Recoder>, limits: Limits) -> Ahead<'a> {
        let mut buf = rt::buf_pool().get();
        if buf.append(rest) < rest.len() {
            buf = Buf::from_vec(rest.to_vec());
        }
        let (opened, buf, kind) = match recoder {
            Some(r) => {
                let gives = r.gives();
                let opened = Box::new(Opened::new(Raw::Server(server), r, Some(buf)));
                let mut buf = rt::buf_pool().get();
                opened.at_hand(&mut buf);
                (Some(opened), buf, gives)
            }
            None => (None, buf, kind),
        };
        Ahead { server, opened, kind, buf: Some(buf), limits, seen: Vec::new() }
    }

    /// Looks at what is here now.
    pub async fn look(&mut self) {
        // (Nothing is waited for. A body that is broken shows that when it goes on.)
        let _ = self.wait(0, Duration::from_secs(1)).await;
    }

    /// Waits until `enough` bytes are here, or all of it.
    pub async fn wait(&mut self, enough: usize, time: Duration) -> Result<(), BodyError> {
        let source = self.opened.as_deref().map_or(Source::Server(self.server), Source::Opened);
        self.seen = peek_body(&source, &mut self.buf, 0, self.kind, enough, None, &self.limits, time).await?;
        Ok(())
    }

    pub fn seen(&self) -> &[u8] {
        &self.seen
    }
}
