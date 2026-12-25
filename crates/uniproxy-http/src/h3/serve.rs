//! Accepting the clients of a QUIC endpoint.

use std::cell::Cell;
use std::io;
use std::pin::pin;
use std::rc::{Rc, Weak};

use uniproxy_acl::conn_error::ConnError;
use uniproxy_acl::ctx::TlsSession;
use uniproxy_core::client_ctx::Wire;
use uniproxy_core::front_rules::Guest;
use uniproxy_core::greeting::{ClientTls, Ends};
use uniproxy_core::sessions::{Door, QuicState, Session, Way};
use uniproxy_h3::ErrorCode;
use uniproxy_quic::{Connection, Endpoint, Failed, Listener, Lost, Verdict};
use uniproxy_rt::{self as rt, PathState, ThreadCtx};

use super::link::Link;
use crate::client_conn::{ClientConn, Speaks};
use crate::h1::Counted;
use crate::mux::{Client, attend};
use crate::service::Worker;

/// The accept loop for HTTP/3 on the current thread, to be spawned. Its clients come through the
/// gate of the HTTPS listener. While one of them waits there for a place, the others are refused
/// before their handshake, and know at once that they have to go on with HTTPS.
pub fn serve_http3(listener: &Listener, thread: &ThreadCtx, worker: Rc<Worker>) -> io::Result<impl Future<Output = ()> + use<>> {
    let full = Rc::new(Cell::new(false));
    let (is_full, w) = (full.clone(), worker.clone());
    let endpoint = listener.local(thread, move |attempt| match w.judge(attempt) {
        Verdict::Accept if is_full.get() => Verdict::Refuse,
        // A proven client is accepted when the verdict is a Retry: the same gate must hold for it.
        Verdict::Retry if attempt.proven && is_full.get() => Verdict::Refuse,
        verdict => verdict,
    })?;
    Ok(accept(endpoint, listener.close_handle().watch(), worker, full))
}

async fn accept(endpoint: Endpoint, closing: rt::Closing, worker: Rc<Worker>, full: Rc<Cell<bool>>) {
    let _alive = rt::AcceptLoop::enter();
    let door = Door::of(worker.svc.gate(true));
    loop {
        let next = match closing.until(pin!(endpoint.accept())).await {
            Some(next) => next,
            // Those that have begun already do not know that this listener is about to end.
            None => {
                endpoint.close();
                endpoint.accept().await
            }
        };
        let quic = match next {
            None => return,
            Some(Ok(quic)) => Rc::new(quic),
            Some(Err(Failed { from, to, why })) => {
                worker.lost(Ends { client: from.into(), local: Some(to.into()) }, true, handshake_error(&why));
                continue;
            }
        };
        let way = OverQuic(Rc::downgrade(&quic));
        let ends = Ends { client: quic.peer_addr().into(), local: Some(quic.local_addr().into()) };
        full.set(true);
        let admitted = worker.admit(true, Wire::NewOver(&way), ends, &uniproxy_config::model::AcceptProxy::No).await;
        full.set(false);
        // (There is only one way to end a connection of QUIC, whatever the rule asks for.)
        let Ok((place, guest)) = admitted else {
            way.end();
            continue;
        };
        let session = Session::begin_with(&door, guest.ends.client, way);
        let mut conn = known(&quic, guest, session);
        let w = worker.clone();
        rt::spawn(async move {
            let _place = place;
            if !w.welcomes(&mut conn) {
                return;
            }
            let _counted = Counted::open(&w, &conn);
            let link = Link::new(Client::new(w, conn), quic);
            let timers = attend(&link);
            link.run().await;
            timers.abort();
        });
    }
}

/// What it says of a client that its handshake has come to nothing.
fn handshake_error(why: &Lost) -> ConnError {
    match why {
        Lost::TimedOut => ConnError::TlsTimeout,
        Lost::Closed(_) | Lost::ByUs => ConnError::TlsEmpty,
        Lost::Failed(_) => ConnError::TlsHandshake,
    }
}

/// The way to a client of HTTP/3.
struct OverQuic(Weak<Connection>);

impl Way for OverQuic {
    fn end(&self) -> bool {
        self.0.upgrade().is_some_and(|quic| {
            let open = !quic.is_closed();
            quic.close(ErrorCode::H3_NO_ERROR.0, "");
            open
        })
    }

    fn path(&self) -> PathState {
        self.0.upgrade().map(|quic| quic.path()).unwrap_or_default()
    }

    fn quic(&self) -> Option<QuicState> {
        let quic = self.0.upgrade()?;
        let figures = quic.figures();
        Some(QuicState {
            handshaking: figures.handshaking,
            closed: figures.closed,
            local: quic.local_addr().into(),
            rtt: figures.rtt,
            min_rtt: figures.min_rtt,
            cwnd: figures.cwnd,
            mtu: figures.mtu,
            sent_packets: figures.sent_packets,
            lost_packets: figures.lost_packets,
            lost_bytes: figures.lost_bytes,
            congestion_events: figures.congestion_events,
        })
    }
}

/// What is known of a client after its handshake. (The library does not tell the cipher, nor which
/// certificate was shown.)
fn known(quic: &Connection, guest: Guest, session: Session) -> ClientConn {
    let tls = ClientTls {
        sni: quic.server_name(),
        alpn: quic.protocol(),
        session: Some(TlsSession { protocol: "TLSv1.3", cipher: None, key_bits: None, resumed: false, curve: None }),
        ..ClientTls::default()
    };
    ClientConn {
        tls: Some(Rc::new(tls)),
        speaks: Speaks::Http3,
        ready: rt::now(),
        ..ClientConn::of(guest, quic.since(), session)
    }
}
