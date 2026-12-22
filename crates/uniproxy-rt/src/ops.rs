//! Operations that the driver has been given, by token.

use std::task::Waker;

use uniproxy_io::{Op, Token};

/// A token is the number of a slot and how many operations that slot has had before, so that a
/// late completion of an earlier one is not taken for this one's.
#[derive(Default)]
pub(crate) struct Ops {
    slots: Vec<Slot>,
    free: Vec<u32>,
}

struct Slot {
    turn: u32,
    state: State,
}

enum State {
    Free,
    Waiting(Waker),
    Done(Op),
}

impl Ops {
    /// The token of a new operation, for which `waker` waits.
    pub fn begin(&mut self, waker: Waker) -> Token {
        let i = self.free.pop().unwrap_or_else(|| {
            self.slots.push(Slot { turn: 0, state: State::Free });
            (self.slots.len() - 1) as u32
        });
        let slot = &mut self.slots[i as usize];
        slot.state = State::Waiting(waker);
        (u64::from(slot.turn) << 32) | u64::from(i)
    }

    /// The result, once there is one: the token is over then. Until that, `waker` waits.
    pub fn take(&mut self, token: Token, waker: &Waker) -> Option<Op> {
        match &mut self.slot(token)?.state {
            State::Waiting(w) => {
                w.clone_from(waker);
                None
            }
            _ => match self.end(token) {
                Some(State::Done(op)) => Some(op),
                _ => None,
            },
        }
    }

    /// Takes in the result of `token`; returns who waits for it. If the operation has been given
    /// up, the result is dropped.
    pub fn finish(&mut self, token: Token, op: Op) -> Option<Waker> {
        match std::mem::replace(&mut self.slot(token)?.state, State::Done(op)) {
            State::Waiting(w) => Some(w),
            _ => None,
        }
    }

    /// Nobody waits for `token` any more.
    pub fn give_up(&mut self, token: Token) {
        self.end(token);
    }

    fn slot(&mut self, token: Token) -> Option<&mut Slot> {
        self.slots.get_mut((token & 0xffff_ffff) as usize).filter(|s| s.turn == (token >> 32) as u32)
    }

    fn end(&mut self, token: Token) -> Option<State> {
        let slot = self.slot(token)?;
        slot.turn = slot.turn.wrapping_add(1);
        let state = std::mem::replace(&mut slot.state, State::Free);
        self.free.push((token & 0xffff_ffff) as u32);
        Some(state)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn done(n: usize) -> Op {
        Op::Send(Ok(n), uniproxy_buf::Buf::from_vec(Vec::new()))
    }

    #[test]
    fn a_result_is_handed_out_once() {
        let mut ops = Ops::default();
        let t = ops.begin(Waker::noop().clone());
        assert!(ops.take(t, Waker::noop()).is_none());
        assert!(ops.finish(t, done(7)).is_some());
        assert!(matches!(ops.take(t, Waker::noop()), Some(Op::Send(Ok(7), _))));
        assert!(ops.take(t, Waker::noop()).is_none());
    }

    #[test]
    fn a_late_result_does_not_reach_the_next_operation_in_the_slot() {
        let mut ops = Ops::default();
        let old = ops.begin(Waker::noop().clone());
        ops.give_up(old);
        let new = ops.begin(Waker::noop().clone());
        assert_eq!((old as u32, old == new), (new as u32, false));
        assert!(ops.finish(old, done(1)).is_none());
        ops.give_up(old);
        assert!(ops.take(new, Waker::noop()).is_none());
        assert!(ops.finish(new, done(2)).is_some());
        assert!(matches!(ops.take(new, Waker::noop()), Some(Op::Send(Ok(2), _))));
    }
}
