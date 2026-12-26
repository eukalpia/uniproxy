//! Requests that come as early data (HAProxy `allow-0rtt`, RFC 8470): before the handshake is over, so that they may be the
//! repetition of what somebody has recorded.
//!
//! Only a request that does nothing by being repeated goes on at once: a safe method, without a body and without another
//! protocol after it. Every other one waits for the end of the handshake, as do those that a rule holds back
//! (`wait-for-handshake`). A server is told of a request that has not waited (`Early-Data: 1`). If it does not want
//! it like that (425), it gets the request once more when the handshake is over; the client hears nothing of that.

use std::future::Future;
use std::pin::Pin;
use std::rc::{Rc, Weak};
use std::time::Duration;

use uniproxy_core::greeting::Unfinished;
use uniproxy_h1::{BodyKind, Method, Request};
use uniproxy_quic::Connection;
use uniproxy_rt as rt;
use uniproxy_tls::EarlyData;

/// The field that tells a server of it.
pub(crate) const FIELD: &[u8] = b"early-data";
/// The server does not want to take a request that may be a repetition.
pub(crate) const TOO_EARLY: u16 = 425;

/// A handshake over TCP.
#[derive(Debug)]
struct OverTcp {
    data: EarlyData,
    /// The connection has a reader of its own (HTTP/2), which comes to the end of the handshake by itself.
    has_reader: bool,
    limit: Duration,
}

impl Unfinished for OverTcp {
    fn is_pending(&self) -> bool {
        self.data.is_pending()
    }

    fn finish<'a>(&'a self) -> Pin<Box<dyn Future<Output = bool> + 'a>> {
        Box::pin(async move {
            let end = async {
                if self.has_reader {
                    self.data.finished().await;
                    return true;
                }
                self.data.finish().await.is_ok()
            };
            rt::timeout(self.limit, end).await.unwrap_or(false)
        })
    }

    fn passes<'a>(&'a self) -> Pin<Box<dyn Future<Output = bool> + 'a>> {
        Box::pin(async { rt::timeout(self.limit, self.data.finished()).await.is_ok() })
    }
}

/// `limit`: how long the rest of the handshake may take.
pub(crate) fn over_tcp(data: EarlyData, has_reader: bool, limit: Duration) -> Rc<dyn Unfinished> {
    Rc::new(OverTcp { data, has_reader, limit })
}

/// A handshake of QUIC, whose connection always has a reader.
struct OverQuic {
    quic: Weak<Connection>,
    limit: Duration,
}

impl std::fmt::Debug for OverQuic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "OverQuic(pending: {})", self.is_pending())
    }
}

impl Unfinished for OverQuic {
    fn is_pending(&self) -> bool {
        self.quic.upgrade().is_none_or(|quic| quic.is_pending())
    }

    fn finish<'a>(&'a self) -> Pin<Box<dyn Future<Output = bool> + 'a>> {
        Box::pin(async move {
            let Some(quic) = self.quic.upgrade() else { return false };
            rt::timeout(self.limit, quic.established()).await.unwrap_or(false)
        })
    }

    fn passes<'a>(&'a self) -> Pin<Box<dyn Future<Output = bool> + 'a>> {
        self.finish()
    }
}

pub(crate) fn over_quic(quic: &Rc<Connection>, limit: Duration) -> Rc<dyn Unfinished> {
    Rc::new(OverQuic { quic: Rc::downgrade(quic), limit })
}

/// Whether nothing happens if `req` is served twice.
pub(crate) fn may_be_repeated(req: &Request<'_, '_>, body: BodyKind) -> bool {
    let is_safe = matches!(req.method, Method::Get | Method::Head | Method::Options | Method::Trace);
    is_safe && body == BodyKind::None && !req.headers.iter().any(|h| h.name.eq_ignore_ascii_case(b"upgrade"))
}
