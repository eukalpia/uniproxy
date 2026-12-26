//! One direction of a tunnel, which the driver serves by itself: what comes on one socket goes to another
//! one, and nobody is woken for it. A tunnel that is silent holds no memory for what may come.

use std::cell::Cell;
use std::task::Waker;
use std::time::Instant;

use uniproxy_buf::{Buf, BufPool};

use crate::driver::SockKey;

/// So many bytes at once are worth a pipe.
const MUCH: usize = 32 * 1024;

/// Where a flow is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    /// Its source has to send something.
    Source,
    /// Its sink has to take something.
    Sink,
    Over(Over),
}

/// Why the driver has stopped to serve a flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Over {
    /// The source has said all that it had to say, and the sink has it.
    End,
    /// So much comes at once that there are better ways for it.
    Much,
    SourceLost,
    SinkLost,
}

/// What the driver and the task of the tunnel both know of one direction.
pub struct Flow {
    pool: BufPool,
    /// Larger ones, and how many of them may be in use.
    large: (BufPool, usize),
    /// An ordinary one was too small lately.
    wide: Cell<bool>,
    /// Bytes that have come from the source.
    moved: Cell<u64>,
    /// When something last moved,
    last: Cell<Instant>,
    /// and when something last came from the source.
    heard: Cell<Instant>,
    stage: Cell<Stage>,
    /// Who waits for the end,
    waker: Cell<Option<Waker>>,
    /// and also wants to know when something moves.
    tells: Cell<bool>,
}

impl Flow {
    /// `pool`: of the buffers for what comes. `large`: another one for a flow that needs them, and how many
    /// may be in use there.
    pub fn new(pool: BufPool, large: (BufPool, usize), now: Instant) -> Flow {
        Flow { pool, large, wide: Cell::new(false), moved: Cell::new(0), last: Cell::new(now), heard: Cell::new(now), stage: Cell::new(Stage::Source), waker: Cell::new(None), tells: Cell::new(false) }
    }

    pub fn moved(&self) -> u64 {
        self.moved.get()
    }

    pub fn last(&self) -> Instant {
        self.last.get()
    }

    /// When the source has said something. (At first, the beginning.)
    pub fn heard(&self) -> Instant {
        self.heard.get()
    }

    pub fn stage(&self) -> Stage {
        self.stage.get()
    }

    /// For who serves it instead of the driver.
    pub fn set_stage(&self, stage: Stage) {
        self.stage.set(stage);
    }

    /// `n` more bytes have come, just `now`.
    pub fn came(&self, n: usize, now: Instant) {
        self.moved.set(self.moved.get() + n as u64);
        self.heard.set(now);
        self.moves(now);
    }

    /// Something has moved. (It may be that it is to move at `at`, which is later than now.)
    pub fn moves(&self, at: Instant) {
        self.last.set(self.last.get().max(at));
    }

    /// `waker` is woken at the end.
    pub fn wakes(&self, waker: &Waker) {
        let known = self.waker.take().filter(|w| w.will_wake(waker));
        self.waker.set(Some(known.unwrap_or_else(|| waker.clone())));
    }

    /// Whether it is woken as well when something moves, once.
    pub fn tells(&self, tells: bool) {
        self.tells.set(tells);
    }

    pub(crate) fn buf(&self) -> Buf {
        let (large, most) = &self.large;
        if self.wide.get() && large.handed_out() < *most { large.get() } else { self.pool.get() }
    }

    /// `n` bytes have come at once, which `filled` the buffer or not. Whether that is too much for buffers.
    pub(crate) fn overflows(&self, n: usize, filled: bool) -> bool {
        let wide = self.wide.replace(self.wide.get() || filled);
        wide && (filled || n >= MUCH)
    }

    /// Who has to be woken for a movement.
    pub(crate) fn told(&self) -> Option<Waker> {
        if self.tells.replace(false) { self.waker.take() } else { None }
    }

    /// Who has to be woken for the end.
    pub(crate) fn ends(&self, how: Over) -> Option<Waker> {
        self.stage.set(Stage::Over(how));
        self.waker.take()
    }
}

/// Bytes of a flow on their way: from whom, to whom.
pub(crate) struct Passing {
    pub from: SockKey,
    pub to: SockKey,
    pub flow: std::rc::Rc<Flow>,
    pub buf: Buf,
    /// There was more than there was room for.
    pub much: bool,
}
