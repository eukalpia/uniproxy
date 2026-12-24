//! What has arrived on a stream and was not taken yet.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::future::poll_fn;
use std::task::{Poll, Waker};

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

/// What has arrived of a message body and was not taken yet.
#[derive(Default)]
pub(crate) struct Inbox {
    pieces: RefCell<VecDeque<Vec<u8>>>,
    /// Bytes in `pieces`.
    waiting: Cell<usize>,
    /// Bytes that the peer has not been allowed to send again: those in `pieces`, and those that
    /// were taken and are not out of memory yet.
    owed: Cell<usize>,
    ended: Cell<bool>,
    trailers: RefCell<Vec<(Vec<u8>, Vec<u8>)>>,
    /// Something arrived, or nothing more will.
    pub arrived: Notify,
    /// The stream can send again, or never will.
    pub writable: Notify,
}

impl Inbox {
    /// Adds a piece of the body; `end`: it was the last one.
    pub fn push(&self, piece: Vec<u8>, end: bool) {
        if !piece.is_empty() {
            self.counts(piece.len());
            self.pieces.borrow_mut().push_back(piece);
        }
        self.told(end);
    }

    /// The same for pieces as small as a datagram: whoever takes them gets them in larger ones.
    pub fn append(&self, piece: &[u8], end: bool) {
        if !piece.is_empty() {
            self.counts(piece.len());
            let mut pieces = self.pieces.borrow_mut();
            match pieces.back_mut() {
                Some(last) if last.len() + piece.len() <= PIECE => last.extend_from_slice(piece),
                _ => pieces.push_back(piece.to_vec()),
            }
        }
        self.told(end);
    }

    fn counts(&self, n: usize) {
        self.waiting.set(self.waiting.get() + n);
        self.owed.set(self.owed.get() + n);
    }

    fn told(&self, end: bool) {
        if end {
            self.ended.set(true);
        }
        self.arrived.notify();
    }

    /// The trailers have come, and with them the end.
    pub fn close(&self, trailers: Vec<(Vec<u8>, Vec<u8>)>) {
        self.trailers.replace(trailers);
        self.told(true);
    }

    /// The next piece, if one is here.
    pub fn pop(&self) -> Option<Vec<u8>> {
        let piece = self.pieces.borrow_mut().pop_front()?;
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

    pub fn waiting(&self) -> usize {
        self.waiting.get()
    }

    pub fn owed(&self) -> usize {
        self.owed.get()
    }

    /// `n` bytes are out of memory. Gives how many of them the peer may send again.
    pub fn repay(&self, n: usize) -> usize {
        let n = n.min(self.owed.get());
        self.owed.set(self.owed.get() - n);
        n
    }

    /// A copy of what is here; it stays.
    pub fn peek(&self) -> Vec<u8> {
        self.pieces.borrow().iter().flatten().copied().collect()
    }

    pub fn has_trailers(&self) -> bool {
        !self.trailers.borrow().is_empty()
    }

    /// The trailer fields, once the body has ended.
    pub fn take_trailers(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        self.trailers.take()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
