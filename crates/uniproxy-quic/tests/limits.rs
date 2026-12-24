//! Who is let in, and for how long.

use std::cell::{Cell, OnceCell, RefCell};
use std::io::ErrorKind;
use std::net::UdpSocket;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use uniproxy_quic::{Failed, Lost, Settings, Verdict};
use uniproxy_rt as rt;

use crate::relay::{Network, relay};
use crate::support::{NAME, Pair, ask, echo, everybody, lost, some_bytes, tls, until};

fn hasty() -> Settings {
    Settings { handshake_timeout: Duration::from_millis(400), ..Settings::default() }
}

#[test]
fn a_client_proves_its_address_when_it_is_asked() {
    rt::block_on(async {
        let seen = Rc::new(RefCell::new(Vec::new()));
        let sees = seen.clone();
        let settings = Settings { retry_from: 0, ..Settings::default() };
        let pair = Pair::new(settings, Settings::default(), move |attempt| {
            sees.borrow_mut().push(attempt.proven);
            Verdict::Accept
        });
        let (client, server) = pair.connect().await;
        assert_eq!(*seen.borrow(), [false, true]);
        rt::spawn(async { drop(echo(server).await) });
        assert_eq!(ask(&client, b"hello".to_vec()).await, b"hello");
    });
}

#[test]
fn a_client_may_be_refused_or_left_without_an_answer() {
    rt::block_on(async {
        for (verdict, kind) in [(Verdict::Refuse, ErrorKind::Other), (Verdict::Ignore, ErrorKind::TimedOut)] {
            let pair = Pair::new(Settings::default(), hasty(), move |_| verdict);
            let refused = pair.dialer.connect(pair.addr, NAME, &pair.tls).await.err().expect("not let in");
            assert_eq!(refused.kind(), kind, "{verdict:?}: {refused}");
        }
    });
}

/// Who is let in and does not finish its handshake is told of as well.
#[test]
fn a_handshake_that_fails_is_told_with_its_ends() {
    rt::block_on(async {
        let pair = Pair::new(hasty(), hasty(), everybody);
        // This one does not trust the certificate, and says so.
        let (_, stranger) = tls();
        let distrusts = pair.dialer.tls(stranger).unwrap();
        assert!(pair.dialer.connect(pair.addr, NAME, &distrusts).await.is_err());
        let Failed { from, to, why } = pair.endpoint.accept().await.expect("not closed").err().expect("no connection");
        assert!(from.ip().is_loopback() && from != to, "{from}");
        assert_eq!(to, pair.addr);
        assert!(matches!(&why, Lost::Failed(text) if text.contains("certificate")), "{why:?}");
        // The next one is not disturbed by it.
        pair.connect().await;
    });
}

#[test]
fn a_dropped_endpoint_takes_no_more_clients_and_keeps_its_connections() {
    rt::block_on(async {
        let pair = Pair::new(Settings::default(), hasty(), everybody);
        let (client, server) = pair.connect().await;
        rt::spawn(async { drop(echo(server).await) });
        let Pair { endpoint, dialer, tls, addr } = pair;
        drop(endpoint);
        assert!(dialer.connect(addr, NAME, &tls).await.is_err());
        drop(dialer);
        let message = some_bytes(100_000);
        assert!(ask(&client, message.clone()).await == message);
    });
}

/// The process is told to stop when a client has just begun its handshake.
#[test]
fn a_client_that_has_begun_is_let_in_after_the_end() {
    rt::block_on(async {
        let begun = Rc::new(Cell::new(false));
        let begins = begun.clone();
        let Pair { endpoint, dialer, tls, addr } = Pair::new(Settings::default(), Settings::default(), move |_| {
            begins.set(true);
            Verdict::Accept
        });
        rt::spawn(async move {
            while !begun.get() {
                rt::yield_now().await;
            }
            endpoint.close();
            while let Some(Ok(server)) = endpoint.accept().await {
                rt::spawn(async { drop(echo(server).await) });
            }
        });
        let client = dialer.connect(addr, NAME, &tls).await.unwrap();
        assert_eq!(ask(&client, b"hello".to_vec()).await, b"hello");
        let late = dialer.connect(addr, NAME, &tls).await.err().expect("not let in");
        assert_eq!(late.kind(), ErrorKind::Other, "refused, not left alone: {late}");
    });
}

/// One that has begun and says no more does not hold up the end for long.
#[test]
fn a_silent_client_does_not_hold_up_the_end() {
    rt::block_on(async {
        let network = Rc::new(OnceCell::<Arc<Network>>::new());
        let cut = network.clone();
        let Pair { endpoint, dialer, tls, addr } = Pair::new(Settings::default(), hasty(), move |_| {
            // From here on nothing gets through, neither way.
            cut.get().unwrap().loses_one_of.store(1, Ordering::Relaxed);
            Verdict::Accept
        });
        let relay = relay(addr);
        assert!(network.set(relay.network.clone()).is_ok());
        assert!(dialer.connect(relay.addr, NAME, &tls).await.is_err());
        let since = Instant::now();
        endpoint.close();
        // What becomes of it is told if it is known in time.
        while let Some(next) = endpoint.accept().await {
            assert_eq!(next.err().expect("cut off").why, Lost::TimedOut);
        }
        assert!((Duration::from_secs(2)..Duration::from_secs(6)).contains(&since.elapsed()), "{:?}", since.elapsed());
    });
}

#[test]
fn a_connection_that_is_silent_ends() {
    rt::block_on(async {
        let settings = Settings { idle_timeout: Duration::from_millis(300), ..Settings::default() };
        let pair = Pair::new(settings, Settings::default(), everybody);
        let (client, server) = pair.connect().await;
        let since = Instant::now();
        assert_eq!(until(&server, lost).await, Lost::TimedOut);
        assert!(since.elapsed() >= Duration::from_millis(250), "after {:?}", since.elapsed());
        assert_eq!(pair.endpoint.connections(), 1);
        drop(server);
        assert_eq!(pair.endpoint.connections(), 0, "nothing of it is left");
        drop(client);
    });
}

#[test]
fn a_certificate_for_another_name_is_not_accepted() {
    rt::block_on(async {
        let pair = Pair::new(Settings::default(), hasty(), everybody);
        let e = pair.dialer.connect(pair.addr, "other.test", &pair.tls).await.err().expect("the name is wrong");
        assert!(e.to_string().contains("certificate"), "{e}");
    });
}

#[test]
fn rubbish_harms_nobody() {
    rt::block_on(async {
        let attempts = Rc::new(Cell::new(0));
        let counts = attempts.clone();
        let pair = Pair::new(Settings::default(), Settings::default(), move |_| {
            counts.set(counts.get() + 1);
            Verdict::Accept
        });
        let from = UdpSocket::bind("127.0.0.1:0").unwrap();
        let noise = some_bytes(60_000);
        for (i, piece) in noise.chunks(97).enumerate() {
            let mut datagram = piece.to_vec();
            if i % 3 == 0 {
                // The beginning of a first packet of version 1, with rubbish behind it.
                datagram.splice(..0, [0xc3, 0, 0, 0, 1, 8]);
                datagram.resize(1200, i as u8);
            }
            from.send_to(&datagram[..datagram.len().min(1200)], pair.addr).unwrap();
            if i % 50 == 0 {
                rt::sleep(Duration::from_millis(1)).await;
            }
        }
        from.send_to(&[], pair.addr).unwrap();
        let (client, server) = pair.connect().await;
        assert_eq!(attempts.get(), 1, "rubbish was taken for a client");
        rt::spawn(async { drop(echo(server).await) });
        assert_eq!(ask(&client, b"hello".to_vec()).await, b"hello");
    });
}
