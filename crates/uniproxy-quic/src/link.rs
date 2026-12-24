//! One connection as its endpoint sees it: the library's state, and the way to the socket.

use std::cell::RefCell;
use std::future::{Future, poll_fn};
use std::pin::pin;
use std::rc::Rc;
use std::task::Poll;
use std::time::Instant;

use quinn_proto::{ConnectionEvent, ConnectionHandle, Transmit};
use uniproxy_rt as rt;

use crate::endpoint::Inner;
use crate::notify::Notify;

/// Datagrams in one call, at most, so that the pace of sending stays even.
const MOST_SEGMENTS: usize = 16;
/// Calls until the other connections get their turn.
const MOST_SENDS: usize = 8;

pub(crate) struct Link {
    pub quic: RefCell<quinn_proto::Connection>,
    pub endpoint: Rc<Inner>,
    handle: ConnectionHandle,
    pub since: Instant,
    /// Something arrived, or there is something to send.
    pub woken: Rc<Notify>,
    /// What the socket did not take.
    unsent: RefCell<Option<(Transmit, Vec<u8>)>>,
}

impl Link {
    pub fn new(quic: quinn_proto::Connection, handle: ConnectionHandle, endpoint: Rc<Inner>) -> Link {
        Link { quic: RefCell::new(quic), endpoint, handle, since: rt::now(), woken: Rc::default(), unsent: RefCell::default() }
    }

    pub fn arrived(&self, event: ConnectionEvent) {
        self.quic.borrow_mut().handle_event(event);
        self.woken.notify();
    }

    /// Sends what may be sent now. True: there may be more, but others should have their turn.
    pub fn flush(&self) -> bool {
        let mut quic = self.quic.borrow_mut();
        while let Some(event) = quic.poll_endpoint_events() {
            if let Some(answer) = self.endpoint.concerning(self.handle, event) {
                quic.handle_event(answer);
            }
        }
        let socket = &self.endpoint.socket;
        let mut unsent = self.unsent.borrow_mut();
        if let Some((t, bytes)) = &*unsent
            && !socket.send(t, bytes, Some(&self.woken))
        {
            return false;
        }
        *unsent = None;
        let segments = socket.segments().min(MOST_SEGMENTS);
        let mut out = self.endpoint.out.borrow_mut();
        for _ in 0..MOST_SENDS {
            out.clear();
            let Some(t) = quic.poll_transmit(rt::now(), segments, &mut out) else { return false };
            if !socket.send(&t, &out[..t.size], Some(&self.woken)) {
                let bytes = out[..t.size].to_vec();
                *unsent = Some((t, bytes));
                return false;
            }
        }
        true
    }

    /// Sends what there is and waits until something happens, no longer than `until`.
    pub async fn wait(&self, until: Option<Instant>) {
        if self.flush() {
            return rt::yield_now().await;
        }
        let timer = self.quic.borrow_mut().poll_timeout();
        let mut woken = pin!(self.woken.wait());
        match timer.into_iter().chain(until).min() {
            None => woken.await,
            Some(at) => {
                let mut sleep = pin!(rt::sleep_until(at));
                poll_fn(|cx| match woken.as_mut().poll(cx) {
                    Poll::Ready(()) => Poll::Ready(()),
                    Poll::Pending => sleep.as_mut().poll(cx),
                })
                .await;
            }
        }
        if timer.is_some_and(|at| at <= rt::now()) {
            self.quic.borrow_mut().handle_timeout(rt::now());
        }
    }

    /// Goes on until the peer cannot send anything any more that would need an answer
    /// (RFC 9000, section 10.2).
    pub async fn linger(self: Rc<Self>) {
        loop {
            while self.quic.borrow_mut().poll().is_some() {}
            if self.quic.borrow().is_drained() {
                self.flush(); // the endpoint forgets it
                return;
            }
            self.wait(None).await;
        }
    }
}
