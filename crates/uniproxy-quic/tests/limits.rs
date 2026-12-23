//! Who is let in, and for how long.

use std::cell::{Cell, RefCell};
use std::io::ErrorKind;
use std::net::UdpSocket;
use std::rc::Rc;
use std::time::{Duration, Instant};

use uniproxy_quic::{Lost, Settings, Verdict};
use uniproxy_rt as rt;

use crate::support::{NAME, Pair, ask, echo, everybody, lost, some_bytes, until};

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

#[test]
fn a_connection_that_is_silent_ends() {
    rt::block_on(async {
        let settings = Settings { idle_timeout: Duration::from_millis(300), ..Settings::default() };
        let (client, server) = Pair::new(settings, Settings::default(), everybody).connect().await;
        let since = Instant::now();
        assert_eq!(until(&server, lost).await, Lost::TimedOut);
        assert!(since.elapsed() >= Duration::from_millis(250), "after {:?}", since.elapsed());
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
