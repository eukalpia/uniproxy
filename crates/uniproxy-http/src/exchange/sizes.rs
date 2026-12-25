//! How large the answers of a route are, as this thread has seen them. One that an ordinary buffer does not
//! take whole is read into a large one, which spares two system calls, unless it is so large that the rest
//! goes through a pipe.

use std::cell::Cell;

use uniproxy_buf::Buf;
use uniproxy_h1::BodyKind;
use uniproxy_rt as rt;

use crate::io::WORTH_A_PIPE;

/// How often an answer lately was larger than an ordinary buffer, and how often it was so large that
/// a pipe is better: up with each that was, down with the others.
#[derive(Default)]
pub(crate) struct Sizes {
    large: Cell<u8>,
    huge: Cell<u8>,
}

impl Sizes {
    const OFTEN: u8 = 8;
    const MOST: u8 = 16;

    /// A buffer for the next answer. `pipes`: a large body goes through a pipe to this client.
    pub fn buf(&self, pipes: bool) -> Buf {
        let of_large = self.large.get() > Self::OFTEN && !(pipes && self.huge.get() > Self::OFTEN);
        let large = if of_large { rt::large_buf() } else { None };
        large.unwrap_or_else(|| rt::buf_pool().get())
    }

    /// An answer with a head of `head` bytes has come.
    pub fn learn(&self, head: usize, body: BodyKind) {
        let BodyKind::Length(n) = body else { return };
        let (all, ordinary) = ((head as u64).saturating_add(n), rt::buf_pool().buf_size() as u64);
        let note = |count: &Cell<u8>, was: bool| {
            let now = count.get();
            count.set(if was { (now + 4).min(Self::MOST) } else { now.saturating_sub(1) });
        };
        note(&self.large, all > ordinary);
        note(&self.huge, all >= ordinary + WORTH_A_PIPE);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_route_is_taken_for_what_its_answers_have_been() {
        rt::block_on(async {
            let sizes = Sizes::default();
            let room = |pipes| sizes.buf(pipes).capacity();
            let ordinary = room(true);
            let answers = |n: usize, body| (0..n).for_each(|_| sizes.learn(200, BodyKind::Length(body)));
            answers(2, 40_000);
            assert_eq!(room(true), ordinary, "two are no habit");
            answers(1, 40_000);
            assert_eq!((room(true), room(false)), (rt::LARGE_BUF_SIZE, rt::LARGE_BUF_SIZE));
            answers(1, 10);
            assert_eq!(room(true), rt::LARGE_BUF_SIZE, "an exception does not change it");
            answers(12, 1_000_000);
            assert_eq!((room(true), room(false)), (ordinary, rt::LARGE_BUF_SIZE), "with a pipe there is no need for it");
            answers(12, 10);
            sizes.learn(200, BodyKind::Chunked);
            sizes.learn(200, BodyKind::Length(u64::MAX));
            assert_eq!((room(true), room(false)), (ordinary, ordinary));
        });
    }
}
