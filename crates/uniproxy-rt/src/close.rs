//! Closing a listener from outside, while the process goes on.

use std::cell::RefCell;
use std::future::{Future, poll_fn};
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};

use uniproxy_addr::Addr;

/// Closes a listener: its accept loops end, and the port is free once they have.
#[derive(Clone, Default)]
pub struct CloseHandle(Arc<State>);

#[derive(Default)]
struct State {
    /// Where it listens, if its socket is one of the master.
    of_master: Option<Addr>,
    closed: AtomicBool,
    /// One for every accept loop.
    wakers: Mutex<Vec<Waker>>,
}

impl CloseHandle {
    pub(crate) fn of(of_master: Option<Addr>) -> CloseHandle {
        CloseHandle(Arc::new(State { of_master, ..State::default() }))
    }

    pub fn close(&self) {
        if self.0.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        if let Some(addr) = self.0.of_master {
            uniproxy_io::link::closed(addr);
        }
        let wakers = std::mem::take(&mut *self.0.wakers.lock().unwrap_or_else(PoisonError::into_inner));
        wakers.iter().for_each(Waker::wake_by_ref);
    }

    /// For one accept loop.
    pub fn watch(&self) -> Closing {
        Closing { state: self.0.clone(), known: RefCell::default() }
    }
}

/// How an accept loop learns that its listener is closed.
pub struct Closing {
    state: Arc<State>,
    /// The waker that the state has. An accept loop asks for every connection, and mostly with the
    /// same one: then nothing is locked.
    known: RefCell<Option<Waker>>,
}

impl Closing {
    /// What `next` gives, or `None` once the listener is closed or a graceful shutdown starts. What is
    /// there already comes first: a connection that the kernel gave us must not be dropped.
    pub async fn until<T>(&self, next: Pin<&mut impl Future<Output = T>>) -> Option<T> {
        let mut closed = pin!(poll_fn(|cx| self.poll(cx)));
        let mut next = next;
        let next = poll_fn(|cx| match next.as_mut().poll(cx) {
            Poll::Ready(v) => Poll::Ready(Some(v)),
            Poll::Pending => closed.as_mut().poll(cx).map(|()| None),
        });
        crate::until_shutdown(pin!(next)).await.flatten()
    }

    fn poll(&self, cx: &mut Context<'_>) -> Poll<()> {
        let mut known = self.known.borrow_mut();
        if !known.as_ref().is_some_and(|waker| waker.will_wake(cx.waker())) {
            self.state.wakers.lock().unwrap_or_else(PoisonError::into_inner).push(cx.waker().clone());
            *known = Some(cx.waker().clone());
        }
        // After that: who closes it from now on wakes this one.
        match self.state.closed.load(Ordering::Acquire) {
            true => Poll::Ready(()),
            false => Poll::Pending,
        }
    }
}
