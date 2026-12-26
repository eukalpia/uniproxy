//! A body that gets another content coding on its way: what a client has compressed is opened for its
//! servers, or the other way round.
//!
//! This stands between the one who reads a body and the one who writes it, whatever protocols they speak:
//! it takes the bytes as they are framed (a length, chunks) and gives chunks. A thousand bytes may become
//! a million, so it gives a measured piece at a time, and it stops one that grows beyond all reason.
//!
//! Once it is open, a page is put together here too (`ssi`), and the texts in it that others take the place
//! of are changed (`replace`).

use std::cell::{Cell, RefCell};
use std::io;
use std::pin::pin;

use uniproxy_buf::Buf;
use uniproxy_compress::{Decoder, STEP, tells_of_the_coding};
use uniproxy_h1::{BodyKind, ChunkedDecoder, Limits};
use uniproxy_replace::Replacer;
use uniproxy_rt::AsyncStream;
use uniproxy_ssi::Pull;

use super::Coding;
use crate::io::{BodyError, Idle, last_chunk};
use crate::ssi::{Composer, Include};

/// What a body may become without a look at how much it grows.
const FREE: u64 = 1024 * 1024;

/// What becomes of the bytes.
pub(crate) enum Change {
    Open(Decoder),
    Pack(Coding),
    /// The bytes stay as they are, as far as it goes here.
    Keep,
}

/// How much may come out.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Bounds {
    /// In all.
    pub most: Option<u64>,
    /// So many times as much as goes in.
    pub ratio: Option<u32>,
}

/// Why a body cannot go on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Fault {
    /// It is not what its head says, or it ends in the middle.
    Corrupt,
    TooLarge,
}

impl From<Fault> for BodyError {
    fn from(fault: Fault) -> BodyError {
        match fault {
            Fault::Corrupt => BodyError::Coding,
            Fault::TooLarge => BodyError::TooLarge,
        }
    }
}

/// What one step has done.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Step {
    /// So much of the input is used up.
    pub used: usize,
    /// There is more to come out of what is here already.
    pub again: bool,
}

enum Framing {
    /// So much is still to come.
    Length(u64),
    Chunked(Box<ChunkedDecoder>),
    /// Until [`Recoder::ends`].
    Endless,
}

pub(crate) struct Recoder {
    framing: Framing,
    change: Change,
    /// What it is given to then, and then.
    composer: Option<Box<Composer>>,
    replacer: Option<Box<Replacer>>,
    /// The texts of `replacer` were made for one request.
    is_personal: bool,
    /// It gives the bytes without chunks around them.
    bare: bool,
    bounds: Bounds,
    /// The input begins with so many bytes of the body, and so many of its framing behind them.
    held: usize,
    behind: usize,
    /// There is more to come out of `change` before more has to go in.
    full: bool,
    /// And out of `composer` and `replacer`.
    waits: bool,
    /// The address of an include, without which nothing goes on.
    wanted: Option<String>,
    /// Nothing of the body comes behind `held`.
    last: bool,
    /// `change` has said all.
    finished: bool,
    over: bool,
    /// Bytes of the body that have come, and what has become of them.
    came: u64,
    made: u64,
}

impl Recoder {
    pub fn new(framing: BodyKind, change: Change, bounds: Bounds, limits: Limits) -> Recoder {
        let framing = match framing {
            BodyKind::Length(n) => Framing::Length(n),
            BodyKind::None => Framing::Length(0),
            BodyKind::Chunked => Framing::Chunked(Box::new(ChunkedDecoder::keeping_trailers(limits))),
            BodyKind::UntilClose => Framing::Endless,
        };
        Recoder { framing, change, composer: None, replacer: None, is_personal: false, wanted: None, bare: false, bounds, held: 0, behind: 0, full: false, waits: false, last: false, finished: false, over: false, came: 0, made: 0 }
    }

    /// What comes out goes through `composer`, and through a replacer afterwards.
    pub fn composing(self, composer: Box<Composer>) -> Recoder {
        Recoder { composer: Some(composer), ..self }
    }

    /// The include that is wanted now, if one is: [`Self::included`] has to be told what came of it.
    pub fn wanted(&mut self) -> Option<Include> {
        let address = self.wanted.take()?;
        self.composer.as_ref().map(|c| c.include(address))
    }

    /// Something that was made for one request is put into the body, as far as it has gone by. (Only `whose` asks.)
    pub fn is_for_one(&self) -> bool {
        self.is_personal || self.composer.as_ref().is_some_and(|c| c.had_command())
    }

    pub fn waits_for_include(&self) -> bool {
        self.wanted.is_some()
    }

    pub fn included(&mut self, text: Option<Vec<u8>>) {
        if let Some(composer) = &mut self.composer {
            composer.included(text);
        }
    }

    /// What comes out goes through `replacer`. `is_personal`: its texts were made for this request.
    pub fn with(self, replacer: Box<Replacer>, is_personal: bool) -> Recoder {
        Recoder { replacer: Some(replacer), is_personal, ..self }
    }

    /// For a client that knows no chunks (HTTP/1.0): the body ends with the connection.
    pub fn bare(self) -> Recoder {
        Recoder { bare: true, ..self }
    }

    /// How what comes out is framed.
    pub fn gives(&self) -> BodyKind {
        if self.bare { BodyKind::UntilClose } else { BodyKind::Chunked }
    }

    /// All of it has come out, the end of the body as well.
    pub fn is_over(&self) -> bool {
        self.over
    }

    /// Nothing more comes from the peer, of a body that ends with its connection. `false`: it is one that should have
    /// gone on.
    pub fn ends(&mut self) -> bool {
        self.last |= matches!(self.framing, Framing::Endless);
        self.last
    }

    /// Takes some of `input`, which begins with what the step before has not used, and adds what becomes of
    /// it to `out`, in chunks: about [`STEP`] bytes at most.
    pub fn step(&mut self, input: &[u8], out: &mut Vec<u8>) -> Result<Step, Fault> {
        let (mut used, mut plain, mut fed) = (0, Vec::new(), false);
        let mut again = self.wanted.is_some();
        while !self.over && self.wanted.is_none() {
            if self.held > 0 || self.full || self.waits {
                let n = self.change(&input[used..used + self.held], &mut plain)?;
                (used, self.held, fed) = (used + n, self.held - n, true);
                if self.full || self.waits || plain.len() >= STEP {
                    again = true;
                    break;
                }
            } else {
                used += std::mem::take(&mut self.behind);
                if self.last {
                    self.finish(&mut plain)?;
                    if !self.over {
                        again = true;
                        break;
                    }
                } else if !self.unframe(&input[used..], &mut used)? {
                    break;
                }
            }
        }
        let in_pieces = !matches!(self.framing, Framing::Length(_));
        if let Change::Pack(encoder) = &mut self.change
            && (fed && in_pieces && !self.over)
        {
            // Who sends a body in pieces wants them to arrive.
            encoder.flush(&mut plain).map_err(|_| Fault::Corrupt)?;
        }
        if self.bare {
            out.append(&mut plain);
        } else if !plain.is_empty() {
            out.extend_from_slice(format!("{:x}\r\n", plain.len()).as_bytes());
            out.extend_from_slice(&plain);
            out.extend_from_slice(b"\r\n");
        }
        if self.over && !self.bare {
            match &self.framing {
                // (A checksum is of bytes that are others now.)
                Framing::Chunked(framing) => last_chunk(framing.trailers().map(|h| (h.name, h.value)).filter(|(name, _)| !tells_of_the_coding(name)), out),
                _ => last_chunk(std::iter::empty(), out),
            }
        }
        Ok(Step { used, again })
    }

    /// Finds the next bytes of the body in `input`. `false`: there are none.
    fn unframe(&mut self, input: &[u8], used: &mut usize) -> Result<bool, Fault> {
        match &mut self.framing {
            Framing::Length(left) => {
                self.held = usize::try_from(*left).unwrap_or(usize::MAX).min(input.len());
                *left -= self.held as u64;
                self.last = *left == 0;
            }
            Framing::Endless => self.held = input.len(),
            Framing::Chunked(framing) => {
                let piece = framing.decode(input).map_err(|_| Fault::Corrupt)?;
                self.last = piece.done;
                match piece.data {
                    Some(data) => {
                        *used += data.start;
                        (self.held, self.behind) = (data.len(), piece.consumed - data.end);
                    }
                    None => *used += piece.consumed,
                }
                return Ok(piece.consumed > 0 || piece.done);
            }
        }
        Ok(self.held > 0 || self.last)
    }

    /// Returns how much of `input` is used up.
    fn change(&mut self, input: &[u8], plain: &mut Vec<u8>) -> Result<usize, Fault> {
        if self.composer.is_none() && self.replacer.is_none() {
            return self.recode(input, plain);
        }
        let mut used = 0;
        // (What is there goes on before more comes to it.)
        if !self.waits {
            let mut text = Vec::new();
            used = self.recode(input, &mut text)?;
            match (&mut self.composer, &mut self.replacer) {
                (Some(composer), _) => composer.push(&text),
                (None, Some(replacer)) => replacer.push(&text),
                (None, None) => {}
            }
        }
        self.waits = self.drain(plain, false);
        Ok(used)
    }

    /// Adds to `plain` what the composer and the replacer have to say, about [`STEP`] bytes at most. `true`: there
    /// is more without anything that comes from the peer. `last`: nothing comes.
    fn drain(&mut self, plain: &mut Vec<u8>, last: bool) -> bool {
        let Some(composer) = &mut self.composer else { return self.replacer.as_mut().is_some_and(|r| r.pull(plain, STEP, last)) };
        let mut compose = |out: &mut Vec<u8>| match composer.pull(out, STEP, last) {
            Pull::More => true,
            Pull::Wants => false,
            Pull::Include(address) => {
                self.wanted = Some(address);
                true
            }
        };
        let Some(replacer) = &mut self.replacer else { return compose(plain) };
        if replacer.pull(plain, STEP, false) {
            return true;
        }
        let mut text = Vec::new();
        let more = compose(&mut text);
        replacer.push(&text);
        replacer.pull(plain, STEP, last && !more) || more
    }

    fn recode(&mut self, input: &[u8], plain: &mut Vec<u8>) -> Result<usize, Fault> {
        let had = plain.len();
        let used = match &mut self.change {
            Change::Open(decoder) => {
                let done = decoder.decode(input, plain).map_err(|_| Fault::Corrupt)?;
                self.full = done.more;
                done.used
            }
            Change::Pack(encoder) => {
                let some = &input[..input.len().min(STEP)];
                encoder.encode(some, plain).map_err(|_| Fault::Corrupt)?;
                some.len()
            }
            Change::Keep => {
                let some = &input[..input.len().min(STEP)];
                plain.extend_from_slice(some);
                some.len()
            }
        };
        self.came += used as u64;
        self.made += (plain.len() - had) as u64;
        let grown = self.bounds.ratio.is_some_and(|r| self.made > FREE.max(self.came.saturating_mul(r.into())));
        if grown || self.bounds.most.is_some_and(|most| self.made > most) {
            return Err(Fault::TooLarge);
        }
        Ok(used)
    }

    fn finish(&mut self, plain: &mut Vec<u8>) -> Result<(), Fault> {
        if !std::mem::replace(&mut self.finished, true) {
            match &mut self.change {
                Change::Open(decoder) => decoder.finish().map_err(|_| Fault::Corrupt)?,
                Change::Pack(encoder) => encoder.finish(plain).map_err(|_| Fault::Corrupt)?,
                Change::Keep => {}
            }
        }
        self.over = !self.drain(plain, true);
        Ok(())
    }
}

/// The body of a request on its way to a server that gets it in another coding.
pub(crate) struct Recoded {
    recoder: Recoder,
    /// What has come of it with its head and has not been used yet.
    early: Vec<u8>,
}

impl Recoded {
    pub fn new(recoder: Recoder) -> Recoded {
        Recoded { recoder, early: Vec::new() }
    }

    /// Adds to `head` what becomes of the beginning of the body, `early`, as long as that is not much.
    /// Returns whether it is all of it.
    pub fn begin(&mut self, early: Vec<u8>, head: &mut Vec<u8>) -> Result<bool, Fault> {
        let (mut used, enough) = (0, head.len() + STEP);
        loop {
            let step = self.recoder.step(&early[used..], head)?;
            used += step.used;
            if !step.again {
                return Ok(self.recoder.is_over());
            }
            if head.len() >= enough {
                self.early = early;
                self.early.drain(..used);
                return Ok(false);
            }
        }
    }

    /// Sends the rest: what is here of it already, and what `rest` sends.
    pub async fn send<T: AsyncStream>(&mut self, to: &T, idle: Idle<'_>, rest: impl AsyncFnOnce(&Onward<'_, T>) -> Result<(), BodyError>) -> Result<(), BodyError> {
        let early = std::mem::take(&mut self.early);
        let onward = Onward::new(to, &mut self.recoder, idle);
        let sent = async {
            if !early.is_empty() {
                crate::io::send(&onward, Buf::from_vec(early), idle.at_once()).await?;
            }
            rest(&onward).await
        };
        sent.await.map_err(|e| onward.error(e))
    }
}

/// Takes a body, and sends what becomes of it to `to`.
pub(crate) struct Onward<'a, T> {
    to: &'a T,
    recoder: RefCell<&'a mut Recoder>,
    /// Without bandwidth limits: they count what the client sends.
    idle: Idle<'a>,
    fault: Cell<Option<Fault>>,
}

impl<'a, T: AsyncStream> Onward<'a, T> {
    pub fn new(to: &'a T, recoder: &'a mut Recoder, idle: Idle<'a>) -> Onward<'a, T> {
        Onward { to, recoder: RefCell::new(recoder), idle: idle.at_once(), fault: Cell::new(None) }
    }

    /// What `e`, which came of sending to this, really was.
    pub fn error(&self, e: BodyError) -> BodyError {
        self.fault.get().map_or(e, BodyError::from)
    }
}

impl<T: AsyncStream> AsyncStream for Onward<'_, T> {
    async fn recv(&self, buf: Buf) -> (io::Result<usize>, Buf) {
        (Err(io::ErrorKind::Unsupported.into()), buf)
    }

    async fn send_all(&self, mut buf: Buf) -> (io::Result<()>, Buf) {
        loop {
            let mut out = Vec::new();
            let step = self.recoder.borrow_mut().step(buf.as_slice(), &mut out);
            let step = match step {
                Ok(step) => step,
                Err(fault) => {
                    self.fault.set(Some(fault));
                    return (Err(io::ErrorKind::InvalidData.into()), buf);
                }
            };
            buf.advance(step.used);
            if !out.is_empty() {
                // Each piece is a movement: all of them together may take long.
                match self.idle.write(pin!(self.to.send_all(Buf::from_vec(out)))).await {
                    Ok((Ok(()), _)) => {}
                    Ok((Err(e), _)) => return (Err(e), buf),
                    Err(_) => return (Err(io::ErrorKind::TimedOut.into()), buf),
                }
            }
            if !step.again {
                return (Ok(()), buf);
            }
        }
    }

    async fn shutdown_write(&self) -> io::Result<()> {
        self.to.shutdown_write().await
    }
}
