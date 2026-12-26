//! One connection as its endpoint sees it: the library's state, and the way to the socket.

use std::cell::{Cell, RefCell};
use std::future::{Future, poll_fn};
use std::pin::pin;
use std::rc::Rc;
use std::task::Poll;
use std::time::Instant;

use quinn_proto::{ConnectionEvent, ConnectionHandle, Transmit};
use uniproxy_rt as rt;

use crate::endpoint::Inner;
use crate::memory::Part;
use crate::notify::Notify;

/// Datagrams in one call, at most, so that the pace of sending stays even.
const MOST_SEGMENTS: usize = 16;
/// Calls until the other connections get their turn.
const MOST_SENDS: usize = 8;

/// What a client may make us keep while it waits to be let in: about as much as the connection itself takes.
/// It is enough for the requests that a browser begins with. What comes above it is as if it were lost on
/// the way: the client sends it again, and loses nothing but time.
const KEPT_OF_EACH: usize = 32 * 1024;
/// When all that wait have so much together on a thread, each of them may only have [`KEPT_WHEN_MANY`].
const KEPT_OF_ALL: usize = 8 << 20;
const KEPT_WHEN_MANY: usize = 4 * 1024;
/// What the library keeps for a frame, however short it is: an event, and a piece of a buffer.
const PER_FRAME: usize = 96;

/// Whether more is kept for a client that has so much already, while all that wait have `together`.
fn has_room(kept: usize, together: usize) -> bool {
    kept < if together < KEPT_OF_ALL { KEPT_OF_EACH } else { KEPT_WHEN_MANY }
}

/// Whatever a client sends, besides acknowledgements.
fn frames(quic: &quinn_proto::Connection) -> u64 {
    let f = quic.stats().frame_rx;
    let of_streams = f.stream + f.reset_stream + f.stop_sending + f.max_stream_data + f.stream_data_blocked;
    let of_limits = f.max_data + f.max_streams_bidi + f.max_streams_uni + f.data_blocked + f.streams_blocked_bidi + f.streams_blocked_uni;
    of_streams + of_limits + f.crypto + f.new_connection_id + f.retire_connection_id + f.path_challenge + f.path_response
}

pub(crate) struct Link {
    pub quic: RefCell<quinn_proto::Connection>,
    pub endpoint: Rc<Inner>,
    handle: ConnectionHandle,
    pub since: Instant,
    /// Something arrived, or there is something to send.
    pub woken: Rc<Notify>,
    /// What the socket did not take.
    unsent: RefCell<Option<(Transmit, Vec<u8>)>>,
    /// While nobody has let the client in, and so nobody takes what it sends: what is kept for it.
    waits: Cell<Option<usize>>,
    /// What it may keep of the memory that all connections share, if that is limited.
    memory: Option<Part>,
}

impl Link {
    pub fn new(quic: quinn_proto::Connection, handle: ConnectionHandle, endpoint: Rc<Inner>) -> Link {
        let memory = endpoint.shared.send_memory.as_ref().map(Part::of);
        Link { quic: RefCell::new(quic), endpoint, handle, since: rt::now(), woken: Rc::default(), unsent: RefCell::default(), waits: Cell::default(), memory }
    }

    /// A datagram of `size` bytes.
    pub fn arrived(&self, event: ConnectionEvent, size: usize) {
        if let Some((kept, accepting)) = self.waits.get().zip(self.endpoint.accepting.as_ref()) {
            if !has_room(kept, accepting.kept.get()) {
                return;
            }
            let mut quic = self.quic.borrow_mut();
            let before = frames(&quic);
            quic.handle_event(event);
            let more = size + PER_FRAME * (frames(&quic) - before) as usize;
            self.waits.set(Some(kept + more));
            accepting.kept.set(accepting.kept.get() + more);
        } else {
            self.quic.borrow_mut().handle_event(event);
        }
        self.woken.notify();
    }

    /// The client has said what it wants, or has begun to, and there is no certificate for it yet, but there may be one.
    pub fn waits_for_certificate(&self) -> bool {
        self.endpoint.shared.settings.late.is_some() && self.quic.borrow().crypto_session().handshake_data().is_none()
    }

    /// The handshake is complete, and nobody has decided about the client.
    pub fn begins_to_wait(&self) {
        self.waits.set(Some(0));
    }

    /// Somebody takes from now on what the client sends.
    pub fn is_let_in(&self) {
        if let Some(kept) = self.waits.take()
            && let Some(accepting) = &self.endpoint.accepting
        {
            accepting.kept.set(accepting.kept.get() - kept);
        }
    }

    /// Sends what may be sent now. True: there may be more, but others should have their turn.
    pub fn flush(&self) -> bool {
        let mut quic = self.quic.borrow_mut();
        if let Some(memory) = &self.memory {
            // What is on its way, and as much again to go on with.
            let wanted = quic.congestion_state().window().saturating_mul(2);
            quic.set_send_window(memory.ask(wanted.min(self.endpoint.shared.settings.send_window.into())));
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    /// The most that a thread keeps for the clients that wait, a thousand of them as it is by default.
    #[test]
    fn many_that_wait_have_little_together() {
        let (mut kept, mut together) = (vec![0; 1000], 0);
        loop {
            let before = together;
            for kept in &mut kept {
                if has_room(*kept, together) {
                    *kept += 1000;
                    together += 1000;
                }
            }
            if together == before {
                break;
            }
        }
        assert!(kept.iter().all(|kept| *kept >= KEPT_WHEN_MANY), "everybody has room for a request");
        assert!(together < KEPT_OF_ALL + 1000 * (KEPT_WHEN_MANY + 1000), "{together}");
        assert!(has_room(20_000, 0), "a few may have more");
    }
}
