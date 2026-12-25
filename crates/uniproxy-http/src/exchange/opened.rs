//! The body of a response that a server has compressed, opened as it comes.

use std::cell::RefCell;
use std::io;

use uniproxy_buf::Buf;
use uniproxy_rt::{self as rt, AsyncStream};

use super::recode::{Fault, Recoder};
use crate::server_conn::ServerConn;

/// Reads from a server and gives chunks, which is what becomes of the body.
pub(crate) struct Opened<'a> {
    server: &'a ServerConn,
    state: RefCell<State>,
}

struct State {
    recoder: Recoder,
    /// What has come from the server and is not used yet. Not here while more is being read.
    input: Option<Buf>,
    /// What has become of it, and how much of that is gone.
    out: Vec<u8>,
    gone: usize,
}

impl<'a> Opened<'a> {
    /// `input`: what has come behind the head.
    pub fn new(server: &'a ServerConn, recoder: Recoder, input: Option<Buf>) -> Opened<'a> {
        Opened { server, state: RefCell::new(State { recoder, input, out: Vec::new(), gone: 0 }) }
    }

    /// The body has come to its end, and nothing behind it.
    pub fn is_clean(&self) -> bool {
        let state = self.state.borrow();
        state.recoder.is_over() && state.input.as_ref().is_some_and(Buf::is_empty)
    }

    pub async fn recv(&self, mut buf: Buf) -> (io::Result<usize>, Buf) {
        loop {
            match self.state.borrow_mut().next(&mut buf) {
                Ok(Some(n)) => return (Ok(n), buf),
                Ok(None) => {}
                Err(_) => return (Err(io::ErrorKind::InvalidData.into()), buf),
            }
            let mut input = self.state.borrow_mut().input.take().unwrap_or_else(|| rt::buf_pool().get());
            input.compact();
            let (got, input) = self.server.recv(input).await;
            let mut state = self.state.borrow_mut();
            state.input = Some(input);
            match got {
                Ok(0) if !state.recoder.ends() => return (Err(io::ErrorKind::UnexpectedEof.into()), buf),
                Ok(_) => {}
                Err(e) => return (Err(e), buf),
            }
        }
    }
}

impl State {
    /// Puts some of what there is into `buf`: how much, 0 at the end. `None`: more has to come from the
    /// server.
    fn next(&mut self, buf: &mut Buf) -> Result<Option<usize>, Fault> {
        loop {
            let ready = &self.out[self.gone..];
            if !ready.is_empty() {
                let room = buf.spare_mut();
                let n = ready.len().min(room.len());
                room[..n].copy_from_slice(&ready[..n]);
                buf.commit(n);
                self.gone += n;
                return Ok(Some(n));
            }
            if self.recoder.is_over() {
                return Ok(Some(0));
            }
            (self.out, self.gone) = (Vec::new(), 0);
            let input = self.input.as_mut().expect("nobody reads now");
            let step = self.recoder.step(input.as_slice(), &mut self.out)?;
            input.advance(step.used);
            if self.out.is_empty() && !step.again {
                return Ok(None);
            }
        }
    }
}
