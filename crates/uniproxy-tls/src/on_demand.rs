//! Certificates that are not there when a client asks for them, and may be in a moment.
//!
//! Over TCP the handshake stops after the ClientHello and waits (see [`Gate`] and
//! [`TlsStream::accept_after`](crate::TlsStream::accept_after)). In QUIC the resolver has to answer at once: it
//! says that the certificate is [`late`], and whoever drives the handshake begins it again when it is there.

use std::cell::RefCell;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;

/// Who gets certificates while clients wait.
pub trait Gate: Send + Sync {
    /// A client at `from` begins a handshake for `name` (at none if it comes over a unix socket). `None`: it goes on at once, with what there is. Else it goes on
    /// when this is over, which it is after a limited time.
    fn wait_for(&self, name: &str, from: Option<IpAddr>) -> Option<Pin<Box<dyn Future<Output = ()>>>>;
}

/// A certificate that is on its way.
pub trait Late: Send + Sync {
    /// It is there, or will not come.
    fn is_over(&self) -> bool;
}

thread_local! {
    static LATE: RefCell<Option<Arc<dyn Late>>> = const { RefCell::new(None) };
}

/// The resolver has no certificate yet for the handshake that this thread is at.
pub fn late(certificate: Arc<dyn Late>) {
    LATE.with(|l| *l.borrow_mut() = Some(certificate));
}

/// What the resolver has said since the last call.
pub fn take_late() -> Option<Arc<dyn Late>> {
    LATE.with(|l| l.borrow_mut().take())
}
