//! The body of a response that is another one for the client, made as it comes: one that a server has
//! compressed is opened, a page is put together with what it includes, and texts in it are replaced.

use std::cell::RefCell;
use std::future::poll_fn;
use std::io;
use std::task::Poll;

use uniproxy_buf::Buf;
use uniproxy_rt::{self as rt, AsyncStream};

use super::recode::{Fault, Recoder};
use crate::files::Reader;
use crate::io::add;
use crate::server_conn::ServerConn;
use crate::ssi::Include;

/// What may wait for the rest of a line of the framing. (No line that is taken is as long.)
const MOST_WAITING: usize = 64 * 1024;

/// Where the bytes come from.
pub(crate) enum Raw<'a> {
    Server(&'a ServerConn),
    Files(&'a Reader),
}

/// Reads them and gives what becomes of the body, framed as [`Recoder::gives`] says. Whoever waits for it may
/// give up and come again: nothing is lost by that.
pub(crate) struct Opened<'a> {
    raw: Raw<'a>,
    state: RefCell<State>,
    /// The page waits for this one.
    include: RefCell<Option<Include>>,
}

/// What has come of the body so far, without where it comes from.
pub(crate) struct State {
    recoder: Recoder,
    /// What has come and is not used yet. (An empty one is gone while more is being read.)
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
        Opened { raw, state: RefCell::new(State { recoder, input, out: Vec::new(), gone: 0, fault: None }), include: RefCell::default() }
    }

    /// To go on somewhere else.
    pub fn into_state(self) -> State {
        self.state.into_inner()
    }

    pub fn go_on(raw: Raw<'a>, state: State) -> Opened<'a> {
        Opened { raw, state: RefCell::new(state), include: RefCell::default() }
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

    /// See [`super::whose`].
    pub fn is_for_one(&self) -> bool {
        super::whose::is_for_one(false, Some(&self.state.borrow().recoder))
    }

    pub async fn recv(&self, mut buf: Buf) -> (io::Result<usize>, Buf) {
        loop {
            if self.include.borrow().is_some() {
                let text = poll_fn(|cx| self.include.borrow_mut().as_mut().map_or(Poll::Ready(None), |text| text.as_mut().poll(cx))).await;
                self.include.take();
                self.state.borrow_mut().recoder.included(text);
            }
            match self.state.borrow_mut().next(&mut buf) {
                Ok(Some(n)) => return (Ok(n), buf),
                Ok(None) => {}
                Err(_) => return (Err(io::ErrorKind::InvalidData.into()), buf),
            }
            let wanted = self.state.borrow_mut().recoder.wanted();
            if wanted.is_some() {
                self.include.replace(wanted);
                continue;
            }
            // A read that is given up takes its buffer with it: it gets none that has something in it.
            let mut read = self.state.borrow_mut().input.take_if(|input| input.is_empty()).unwrap_or_else(|| rt::buf_pool().get());
            read.clear();
            let (got, read) = match self.raw {
                Raw::Server(server) => server.recv(read).await,
                Raw::Files(file) => file.recv(read).await,
            };
            let mut state = self.state.borrow_mut();
            let fits = state.takes(read);
            match got {
                Ok(0) if !state.recoder.ends() => return (Err(io::ErrorKind::UnexpectedEof.into()), buf),
                Ok(_) if !fits => return (Err(io::ErrorKind::InvalidData.into()), buf),
                Ok(_) => {}
                Err(e) => return (Err(e), buf),
            }
        }
    }
}

impl State {
    /// More has come. `false`: too much waits for it already.
    fn takes(&mut self, read: Buf) -> bool {
        let Some(input) = &mut self.input else {
            self.input = Some(read);
            return true;
        };
        let fits = input.len() <= MOST_WAITING;
        input.compact();
        add(&mut self.input, read.as_slice());
        fits
    }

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
            let input = self.input.get_or_insert_with(|| rt::buf_pool().get());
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
