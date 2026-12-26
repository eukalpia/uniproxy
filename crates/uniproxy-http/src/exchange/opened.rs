//! The body of a response that is another one for the client, made as it comes: one that a server has
//! compressed is opened, a page is put together with what it includes, and texts in it are replaced.

use std::cell::RefCell;
use std::io;

use uniproxy_buf::Buf;
use uniproxy_rt::{self as rt, AsyncStream};

use super::recode::{Fault, Recoder};
use crate::files::Reader;
use crate::server_conn::ServerConn;

/// Where the bytes come from.
pub(crate) enum Raw<'a> {
    Server(&'a ServerConn),
    Files(&'a Reader),
}

/// Reads them and gives what becomes of the body, framed as [`Recoder::gives`] says.
pub(crate) struct Opened<'a> {
    raw: Raw<'a>,
    state: RefCell<State>,
}

struct State {
    recoder: Recoder,
    /// What has come and is not used yet. Not here while more is being read.
    input: Option<Buf>,
    /// What has become of it, and how much of that is gone.
    out: Vec<u8>,
    gone: usize,
    /// It is broken: nothing comes after that.
    fault: Option<Fault>,
}

impl<'a> Opened<'a> {
    /// `input`: what has come behind the head.
    pub fn new(raw: Raw<'a>, recoder: Recoder, input: Option<Buf>) -> Opened<'a> {
        Opened { raw, state: RefCell::new(State { recoder, input, out: Vec::new(), gone: 0, fault: None }) }
    }

    /// Puts into `buf` what can be had without reading, as far as there is room.
    pub fn at_hand(&self, buf: &mut Buf) {
        let mut state = self.state.borrow_mut();
        while !buf.spare_mut().is_empty() && matches!(state.next(buf), Ok(Some(1..))) {}
    }

    /// The body has come to its end, and nothing behind it.
    pub fn is_clean(&self) -> bool {
        let state = self.state.borrow();
        state.recoder.is_over() && state.input.as_ref().is_some_and(Buf::is_empty)
    }

    /// What has come is for one visitor (`ssi`).
    pub fn is_for_one(&self) -> bool {
        self.state.borrow().recoder.is_for_one()
    }

    pub async fn recv(&self, mut buf: Buf) -> (io::Result<usize>, Buf) {
        loop {
            match self.state.borrow_mut().next(&mut buf) {
                Ok(Some(n)) => return (Ok(n), buf),
                Ok(None) => {}
                Err(_) => return (Err(io::ErrorKind::InvalidData.into()), buf),
            }
            let wanted = self.state.borrow_mut().recoder.wanted();
            if let Some(include) = wanted {
                let text = include.await;
                self.state.borrow_mut().recoder.included(text);
                continue;
            }
            let mut input = self.state.borrow_mut().input.take().unwrap_or_else(|| rt::buf_pool().get());
            input.compact();
            let (got, input) = match self.raw {
                Raw::Server(server) => server.recv(input).await,
                Raw::Files(file) => file.recv(input).await,
            };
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
    /// server, or an include.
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
            if self.recoder.waits_for_include() {
                return Ok(None);
            }
            (self.out, self.gone) = (Vec::new(), 0);
            let input = self.input.as_mut().expect("nobody reads now");
            if let Some(fault) = self.fault {
                return Err(fault);
            }
            let step = self.recoder.step(input.as_slice(), &mut self.out).inspect_err(|fault| self.fault = Some(*fault))?;
            input.advance(step.used);
            if self.out.is_empty() && !step.again {
                return Ok(None);
            }
        }
    }
}
