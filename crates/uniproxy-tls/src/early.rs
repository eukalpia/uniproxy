//! Early data of clients (TLS 1.3, 0-RTT; HAProxy `allow-0rtt`): what a client sends together with its first message, before
//! the handshake is over.
//!
//! Whoever has recorded such a message can send it again, so what is in it may have been said by somebody else, and
//! before. rustls takes early data only with a session that is kept here, and a session is used once: the second
//! message with it gets a full handshake, and its early data is not read. That holds for the listeners of one process.
//! Whoever acts on early data has to know that it is, all the same ([`EarlyData::is_pending`]): a client whose early
//! data was not taken sends it again by itself.

use std::cell::{Cell, RefCell};
use std::fmt;
use std::future::poll_fn;
use std::io;
use std::rc::Rc;
use std::task::{Poll, Waker};

use crate::engine::Engine;

/// The most early data of one connection, which is kept until it is read: a request without a body.
pub(crate) const MOST: u32 = 16 * 1024;

/// What an engine knows of a handshake that is not over, although its client has been heard already.
#[derive(Default)]
pub(crate) struct Pending {
    is_over: Cell<bool>,
    /// All early data was read.
    pub is_read: Cell<bool>,
    waiting: RefCell<Vec<Waker>>,
}

impl Pending {
    pub fn is_over(&self) -> bool {
        self.is_over.get()
    }

    /// The handshake is over: whoever waits for that goes on.
    pub fn end(&self) {
        if !self.is_over.replace(true) {
            self.waiting.take().into_iter().for_each(Waker::wake);
        }
    }

    pub async fn over(&self) {
        poll_fn(|cx| {
            if self.is_over.get() {
                return Poll::Ready(());
            }
            let mut waiting = self.waiting.borrow_mut();
            if !waiting.iter().any(|waker| waker.will_wake(cx.waker())) {
                waiting.push(cx.waker().clone());
            }
            Poll::Pending
        })
        .await
    }
}

/// The handshake of a client that has sent early data.
#[derive(Clone)]
pub struct EarlyData(pub(crate) Rc<Engine>);

impl fmt::Debug for EarlyData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EarlyData(pending: {})", self.is_pending())
    }
}

impl EarlyData {
    /// Whether the client may still be somebody who repeats what another one has said.
    pub fn is_pending(&self) -> bool {
        self.0.pending().is_some_and(|pending| !pending.is_over())
    }

    /// Waits until the handshake is over, while somebody else reads from the connection. (There is no end to it if the
    /// connection breaks: the caller has a limit.)
    pub async fn finished(&self) {
        if let Some(pending) = self.0.pending() {
            pending.over().await;
        }
    }

    /// Reads from the connection until the handshake is over. Nobody else reads from it meanwhile.
    pub async fn finish(&self) -> io::Result<()> {
        self.0.finish_handshake().await
    }
}
