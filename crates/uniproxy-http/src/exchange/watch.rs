//! Noticing that a client has left while nobody reads from it: its request is in our hands, and
//! the server is at work. A server that hears of it can stop (HAProxy `option abortonclose`).

use std::cell::Cell;
use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::task::Poll;

use uniproxy_rt::Leaving;

/// The client that a request is for.
pub(super) struct Caller<'a, O> {
    pub out: &'a mut O,
    pub watch: Watch<'a>,
}

pub(super) struct Watch<'a> {
    leaving: &'a mut Leaving,
    /// It is to be noticed at all.
    wanted: bool,
    /// Whether all of the request has been read. Until then its end is behind what is still to be
    /// read, and whoever reads finds it.
    read: Option<&'a Cell<bool>>,
}

impl<'a> Watch<'a> {
    pub fn new(leaving: &'a mut Leaving, wanted: bool) -> Watch<'a> {
        Watch { leaving, wanted, read: None }
    }

    /// The same, for a request that is still being read: `read` says when that is over.
    pub fn once<'b>(&'b mut self, read: &'b Cell<bool>) -> Watch<'b> {
        Watch { leaving: self.leaving, wanted: self.wanted, read: Some(read) }
    }

    /// Does `work` for the client; `None` if the client leaves before it is done.
    pub async fn during<T>(&mut self, mut work: Pin<&mut impl Future<Output = T>>) -> Option<T> {
        poll_fn(|cx| {
            // The work first: what is done is done.
            if let Poll::Ready(done) = work.as_mut().poll(cx) {
                return Poll::Ready(Some(done));
            }
            if !self.wanted || self.read.is_some_and(|read| !read.get()) {
                return Poll::Pending;
            }
            Pin::new(&mut *self.leaving).poll(cx).map(|()| None)
        })
        .await
    }
}
