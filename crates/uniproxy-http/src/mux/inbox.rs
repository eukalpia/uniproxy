//! What has arrived on a stream and was not taken yet.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::future::poll_fn;
use std::rc::Rc;
use std::task::{Poll, Waker};

use uniproxy_h2conn::Fields;

/// A single-waiter wake-up flag.
#[derive(Default)]
pub(crate) struct Notify {
    set: Cell<bool>,
    waker: RefCell<Option<Waker>>,
}

impl Notify {
    pub fn notify(&self) {
        self.set.set(true);
        if let Some(w) = self.waker.borrow_mut().take() {
            w.wake();
        }
    }

    pub async fn wait(&self) {
        poll_fn(|cx| {
            if self.set.replace(false) {
                return Poll::Ready(());
            }
            *self.waker.borrow_mut() = Some(cx.waker().clone());
            Poll::Pending
        })
        .await
    }
}

/// Small pieces are put together up to this size.
const PIECE: usize = 16 * 1024;

/// A number of bytes, and what they are a part of: the same of all the streams of a connection, if
/// somebody counts that.
#[derive(Default)]
struct Owed {
    own: Cell<usize>,
    of_all: Option<Rc<Cell<usize>>>,
}

impl Owed {
    fn add(&self, n: usize) {
        self.own.set(self.own.get() + n);
        self.of_all.iter().for_each(|all| all.set(all.get() + n));
    }

    /// Takes off `n`, or as many as there are.
    fn take(&self, n: usize) -> usize {
        let n = n.min(self.own.get());
        self.own.set(self.own.get() - n);
        self.of_all.iter().for_each(|all| all.set(all.get() - n));
        n
    }
}

impl Drop for Owed {
    fn drop(&mut self) {
        self.take(usize::MAX);
    }
}

/// What has arrived of a message body and was not taken yet.
#[derive(Default)]
pub(crate) struct Inbox {
    pieces: RefCell<VecDeque<Vec<u8>>>,
    /// Bytes in `pieces`.
    waiting: Cell<usize>,
    /// Bytes that the peer has not been allowed to send again: those in `pieces`, and those that
    /// were taken and are not out of memory yet.
    owed: Owed,
    ended: Cell<bool>,
    /// The peer has broken off the stream, with this code.
    reset: Cell<Option<u64>>,
    trailers: RefCell<Fields>,
    /// Something arrived, or nothing more will.
    pub arrived: Notify,
    /// The stream can send again, or never will.
    pub writable: Notify,
}

impl Inbox {
    /// One of several, of which `of_all` says how much they are owed together.
    pub fn among(of_all: Rc<Cell<usize>>) -> Inbox {
        Inbox { owed: Owed { own: Cell::new(0), of_all: Some(of_all) }, ..Inbox::default() }
    }

    /// Adds a piece of the body; `end`: it was the last one. Small pieces are merged into the
    /// last queued piece up to `PIECE` while large ones are moved without copying.
    pub fn push(&self, piece: Vec<u8>, end: bool) {
        let news = !piece.is_empty();
        if news {
            self.counts(piece.len());
            let mut pieces = self.pieces.borrow_mut();
            match pieces.back_mut() {
                Some(last) if last.len() + piece.len() <= PIECE => last.extend_from_slice(&piece),
                _ => pieces.push_back(piece),
            }
        }
        self.told(end, news);
    }

    /// The same for pieces as small as a datagram: whoever takes them gets them in larger ones.
    pub fn append(&self, piece: &[u8], end: bool) {
        let news = !piece.is_empty();
        if news {
            self.counts(piece.len());
            let mut pieces = self.pieces.borrow_mut();
            match pieces.back_mut() {
                Some(last) if last.len() + piece.len() <= PIECE => last.extend_from_slice(piece),
                _ => pieces.push_back(piece.to_vec()),
            }
        }
        self.told(end, news);
    }

    fn counts(&self, n: usize) {
        self.waiting.set(self.waiting.get() + n);
        self.owed.add(n);
    }

    /// Wakes a waiter for a piece or the end. An empty piece is no news: a waiter that woke for
    /// it would take a new full wait, so empty frames would keep a silent body alive.
    fn told(&self, end: bool, news: bool) {
        if end {
            self.ended.set(true);
        }
        if news || end {
            self.arrived.notify();
        }
    }

    /// The trailers have come, and with them the end.
    pub fn close(&self, trailers: Fields) {
        self.trailers.replace(trailers);
        self.told(true, false);
    }

    /// The next piece, if one is here.
    pub fn pop(&self) -> Option<Vec<u8>> {
        let piece = self.pieces.borrow_mut().pop_front()?;
        self.waiting.set(self.waiting.get() - piece.len());
        Some(piece)
    }

    /// Pops the next piece for sending. When it is smaller than `PIECE`, following queued pieces
    /// that fit within `2 * PIECE` are merged so one write covers them.
    pub fn pop_for_send(&self) -> Option<Vec<u8>> {
        let mut pieces = self.pieces.borrow_mut();
        let mut piece = pieces.pop_front()?;
        if piece.len() < PIECE {
            let max = PIECE * 2;
            while let Some(next) = pieces.front() {
                if piece.len() + next.len() > max {
                    break;
                }
                let next = pieces.pop_front().expect("checked");
                piece.extend_from_slice(&next);
            }
        }
        self.waiting.set(self.waiting.get() - piece.len());
        Some(piece)
    }

    /// The whole body has arrived.
    pub fn has_ended(&self) -> bool {
        self.ended.get()
    }

    pub fn end(&self) {
        self.ended.set(true);
    }

    /// The peer has broken off the stream.
    pub fn broken_off(&self, code: u64) {
        self.reset.set(Some(code));
    }

    /// The code that the peer has broken off the stream with, if it did.
    pub fn reset_code(&self) -> Option<u64> {
        self.reset.get()
    }

    pub fn waiting(&self) -> usize {
        self.waiting.get()
    }

    pub fn owed(&self) -> usize {
        self.owed.own.get()
    }

    /// `n` bytes are out of memory. Gives how many of them the peer may send again.
    pub fn repay(&self, n: usize) -> usize {
        self.owed.take(n)
    }

    /// A copy of what is here; it stays.
    pub fn peek(&self) -> Vec<u8> {
        self.pieces.borrow().iter().flatten().copied().collect()
    }

    pub fn has_trailers(&self) -> bool {
        !self.trailers.borrow().is_empty()
    }

    /// The trailer fields, once the body has ended.
    pub fn take_trailers(&self) -> Fields {
        self.trailers.take()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_all_are_owed_is_known() {
        let all = Rc::new(Cell::new(0));
        let (a, b) = (Inbox::among(all.clone()), Inbox::among(all.clone()));
        a.push(vec![1; 100], false);
        b.append(&[2; 30], false);
        assert_eq!((all.get(), a.repay(60), all.get()), (130, 60, 70));
        drop(a);
        assert_eq!(all.get(), 30);
        drop(b);
        assert_eq!(all.get(), 0);
    }

    #[test]
    fn datagrams_become_larger_pieces_in_their_order() {
        let inbox = Inbox::default();
        let sent: Vec<u8> = (0..40_000u32).map(|i| i as u8).collect();
        sent.chunks(1200).for_each(|piece| inbox.append(piece, false));
        inbox.append(&[], true);
        assert_eq!((inbox.waiting(), inbox.owed(), inbox.has_ended()), (40_000, 40_000, true));
        let pieces: Vec<Vec<u8>> = std::iter::from_fn(|| inbox.pop()).collect();
        assert_eq!(pieces.concat(), sent);
        assert!(pieces.len() == 3 && pieces.iter().all(|p| p.len() <= PIECE), "{} pieces", pieces.len());
    }

    #[test]
    fn what_was_taken_is_owed_until_it_is_out_of_memory() {
        let inbox = Inbox::default();
        inbox.push(vec![1; 100], false);
        assert_eq!(inbox.pop().unwrap().len(), 100);
        assert_eq!((inbox.waiting(), inbox.owed()), (0, 100));
        assert_eq!((inbox.repay(60), inbox.repay(60), inbox.repay(60)), (60, 40, 0));
    }

    #[test]
    fn many_one_byte_pushes_coalesce_into_few_pieces() {
        let inbox = Inbox::default();
        for i in 0..65_535u32 {
            inbox.push(vec![i as u8], false);
        }
        inbox.push(Vec::new(), true);
        assert_eq!((inbox.waiting(), inbox.owed(), inbox.has_ended()), (65_535, 65_535, true));
        let pieces: Vec<Vec<u8>> = std::iter::from_fn(|| inbox.pop()).collect();
        assert!(pieces.len() <= 5, "expected at most 5 pieces, got {}", pieces.len());
        let expected: Vec<u8> = (0..65_535u32).map(|i| i as u8).collect();
        assert_eq!(pieces.concat(), expected);
    }
}
