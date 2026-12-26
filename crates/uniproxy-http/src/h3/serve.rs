//! Accepting the clients of a QUIC endpoint.

use std::cell::Cell;
use std::io;
use std::pin::pin;
use std::rc::{Rc, Weak};

use uniproxy_acl::conn_error::ConnError;
use uniproxy_acl::ctx::TlsSession;
use uniproxy_core::client_ctx::Wire;
use uniproxy_core::front_rules::Guest;
use uniproxy_core::greeting::{ClientTls, Ends, Unfinished};
use uniproxy_core::sessions::{Door, QuicState, Session, Way};
use uniproxy_h3::ErrorCode;
use uniproxy_quic::{Connection, Endpoint, Failed, Listener, Lost, Verdict};
use uniproxy_rt::{self as rt, PathState, ThreadCtx};

use super::link::Link;
use crate::client_conn::{ClientConn, Speaks};
use crate::frontend::FrontId;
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
    let door = Door::of(worker.svc.gate(FrontId::HTTPS));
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
                worker.lost(Ends { client: from.into(), local: Some(to.into()) }, FrontId::HTTPS, handshake_error(&why));
                continue;
            }
        };
        // Only serve HTTP/3 connections: any other negotiated ALPN (such as acme-tls/1) ends here.
        if quic.protocol().as_deref() != Some(b"h3") {
            quic.close(0, "");
            continue;
        }
        let way = OverQuic(Rc::downgrade(&quic));
        let ends = Ends { client: quic.accepted_from().into(), local: Some(quic.accepted_to().into()) };
        full.set(true);
        // Nobody can wait here as long as with HTTPS, where the system keeps the queue. A client that is let go
        // knows that none of its requests was served, and goes on with HTTPS.
        let admitted = rt::timeout(quic.patience(), worker.admit(FrontId::HTTPS, Wire::NewOver(&way), ends, &uniproxy_config::model::AcceptProxy::No)).await;
        full.set(false);
        // (There is only one way to end a connection of QUIC, whatever the rule asks for.)
        let Ok(Ok((place, guest))) = admitted else {
            way.end();
            continue;
        };
        let session = Session::begin_with(&door, guest.ends.client, way);
        let early = quic.is_early().then(|| crate::early::over_quic(&quic, worker.svc.opts.handshake_timeout));
        let mut conn = known(&quic, early, guest, session);
        let w = worker.clone();
        rt::spawn(async move {
            let _place = place;
            if !w.welcomes(&mut conn).await {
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
fn known(quic: &Connection, early: Option<Rc<dyn Unfinished>>, guest: Guest, session: Session) -> ClientConn {
    let tls = ClientTls {
        sni: quic.server_name(),
        alpn: quic.protocol(),
        // (Early data comes with a session that is resumed. Else nobody tells.)
        session: Some(TlsSession { protocol: "TLSv1.3", cipher: None, key_bits: None, resumed: early.is_some(), curve: None, faults: Default::default() }),
        early,
        ..ClientTls::default()
    };
    ClientConn {
        tls: Some(Rc::new(tls)),
        speaks: Speaks::Http3,
        ready: rt::now(),
        ..ClientConn::of(FrontId::HTTPS, guest, quic.since(), session)
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::Duration;

    use rustls::pki_types::PrivatePkcs8KeyDer;
    use uniproxy_io::sock::ListenOpts;
    use uniproxy_quic::{Dialer, Event, Settings as QuicSettings};

    use super::*;
    use crate::{HttpOptions, HttpService};

    #[test]
    fn non_h3_alpn_such_as_acme_tls_is_closed_and_not_served() {
        rt::block_on(async {
            let made = rcgen::generate_simple_self_signed(["a.test".to_owned()]).unwrap();
            let cert = made.cert.der().clone();
            let key = PrivatePkcs8KeyDer::from(made.signing_key.serialize_der());
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let mut server_tls = rustls::ServerConfig::builder_with_provider(provider.clone())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert.clone()], key.into())
                .unwrap();
            server_tls.alpn_protocols = vec![b"acme-tls/1".to_vec(), b"h3".to_vec()];

            let mut roots = rustls::RootCertStore::empty();
            roots.add(cert).unwrap();
            let mut acme_client_tls = rustls::ClientConfig::builder_with_provider(provider.clone())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(roots.clone())
                .with_no_client_auth();
            acme_client_tls.alpn_protocols = vec![b"acme-tls/1".to_vec()];

            let config = uniproxy_config::from_yaml("sites: { a.test: { to: [\"127.0.0.1:1\"] } }", "test.yaml").unwrap();
            let address = |_: &uniproxy_config::model::Address| Ok(SocketAddr::from(([127, 0, 0, 1], 1)));
            let svc = Arc::new(HttpService::build(&config, HttpOptions::default(), address).unwrap());
            let worker = Rc::new(Worker::new(svc, 0, None));

            let listener = Listener::open(
                ([127, 0, 0, 1], 0).into(),
                1,
                &ListenOpts::default(),
                Arc::new(server_tls),
                QuicSettings::default(),
            )
            .unwrap();
            let addr = listener.local_addr();
            let close = listener.close_handle();
            let server_task = rt::spawn(serve_http3(&listener, &ThreadCtx { index: 0, threads: 1 }, worker).unwrap());

            let dialer = Dialer::new(false, QuicSettings::default()).unwrap();
            let conn = dialer.connect(addr, "a.test", &dialer.tls(Arc::new(acme_client_tls)).unwrap()).await.unwrap();
            assert_eq!(conn.protocol().as_deref(), Some(&b"acme-tls/1"[..]));

            let lost = rt::timeout(Duration::from_millis(500), async {
                loop {
                    while let Some(ev) = conn.event() {
                        if let Event::Lost(why) = ev {
                            return why;
                        }
                    }
                    conn.changed().await;
                }
            })
            .await;

            close.close();
            server_task.abort();
            assert!(
                matches!(lost, Ok(Lost::Closed(_))),
                "non-h3 ALPN connection must be closed immediately without serving HTTP/3, got {lost:?}"
            );
        });
    }
}
