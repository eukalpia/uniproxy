//! Something has happened that one task waits for.

use std::cell::{Cell, RefCell};
use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

#[derive(Default)]
pub(super) struct Bell {
    rung: Cell<bool>,
    waker: RefCell<Option<Waker>>,
}

impl Bell {
    pub fn ring(&self) {
        self.rung.set(true);
        self.waker.take().into_iter().for_each(Waker::wake);
    }

    fn poll(&self, cx: &mut Context<'_>) -> Poll<()> {
        if self.rung.replace(false) {
            return Poll::Ready(());
        }
        self.waker.replace(Some(cx.waker().clone()));
        Poll::Pending
    }

    pub async fn wait(&self) {
        poll_fn(|cx| self.poll(cx)).await
    }

    /// Until it rings or `work` is done.
    pub async fn or(&self, mut work: Pin<&mut impl Future<Output = ()>>) {
        poll_fn(|cx| if work.as_mut().poll(cx).is_ready() { Poll::Ready(()) } else { self.poll(cx) }).await
    }
}
