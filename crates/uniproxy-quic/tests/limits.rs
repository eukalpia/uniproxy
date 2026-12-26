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
use crate::support::{NAME, Pair, ask, echo, everybody, listener, lost, some_bytes, tls, until};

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

/// Six clients begin and hear nothing. With a count over all threads, only so many of them are taken at their word.
#[test]
fn the_handshakes_of_all_threads_may_be_counted_together() {
    rt::block_on(async {
        for (total, begun) in [(Some(3), 3), (None, 6)] {
            let (server_tls, client_tls) = tls();
            let listener = listener(2, server_tls, Settings { retry_from_total: total, ..Settings::default() });
            let seen = Rc::new(Cell::new(0));
            let endpoints = [0, 1].map(|index| {
                let seen = seen.clone();
                let admit = move |_: &uniproxy_quic::Attempt| {
                    seen.set(seen.get() + 1);
                    Verdict::Accept
                };
                Rc::new(listener.local(&rt::ThreadCtx { index, threads: 2 }, admit).unwrap())
            });
            for endpoint in &endpoints {
                let endpoint = endpoint.clone();
                rt::spawn(async move { while endpoint.accept().await.is_some() {} });
            }
            let relays: Vec<_> = (0..6).map(|_| relay(listener.local_addr())).collect();
            let got_in = Rc::new(Cell::new(0));
            for relay in &relays {
                relay.network.holds.store(true, Ordering::Relaxed);
                let (to, client_tls, got_in) = (relay.addr, client_tls.clone(), got_in.clone());
                rt::spawn(async move {
                    let dialer = uniproxy_quic::Dialer::new(false, Settings::default()).unwrap();
                    let tls = dialer.tls(client_tls).unwrap();
                    let client = dialer.connect(to, NAME, &tls).await.unwrap();
                    got_in.set(got_in.get() + 1);
                    until(&client, lost).await;
                });
            }
            while seen.get() < 6 {
                rt::sleep(Duration::from_millis(5)).await;
            }
            assert_eq!(endpoints.iter().map(|e| e.connections()).sum::<usize>(), begun, "{total:?}");
            // The others show that they are where they say, and get in as well.
            relays.iter().for_each(|relay| relay.network.holds.store(false, Ordering::Relaxed));
            while got_in.get() < 6 {
                rt::sleep(Duration::from_millis(5)).await;
            }
        }
    });
}

/// What a server writes at once and no client has acknowledged.
#[test]
fn all_connections_together_keep_no_more_than_they_may() {
    const MOST: usize = 128 << 10;
    const CLIENTS: usize = 12;
    rt::block_on(async {
        let kept = async |send_memory: Option<u64>| {
            let pair = Pair::new(Settings { send_memory, ..Settings::default() }, Settings::default(), everybody);
            let mut ends = Vec::new();
            for _ in 0..CLIENTS {
                ends.push(pair.connect().await);
            }
            let block = vec![7; 64 << 10];
            let of_one = |server: &uniproxy_quic::Connection| {
                let id = server.open(true).unwrap();
                std::iter::from_fn(|| server.write_copy(id, &block).ok().filter(|n| *n > 0)).sum::<usize>()
            };
            let kept: Vec<usize> = ends.iter().map(|(_, server)| of_one(server)).collect();
            assert!(kept.iter().all(|n| *n > 0), "{kept:?}");
            // However little it is, everything gets where it has to.
            let done = Rc::new(Cell::new(0));
            for (client, server) in ends {
                let done = done.clone();
                rt::spawn(async { drop(echo(server).await) });
                rt::spawn(async move {
                    let message = some_bytes(300_000);
                    assert!(ask(&client, message.clone()).await == message);
                    done.set(done.get() + 1);
                });
            }
            while done.get() < CLIENTS {
                rt::sleep(Duration::from_millis(5)).await;
            }
            kept.iter().sum::<usize>()
        };
        let limited = kept(Some(MOST as u64)).await;
        assert!(limited <= MOST + CLIENTS * 4096, "{limited}");
        assert!(kept(None).await > 4 * MOST, "each has its own window only");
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

#[test]
fn migration_before_accept_does_not_change_accepted_from() {
    rt::block_on(async {
        let seen_from = Rc::new(Cell::new(None));
        let capture = seen_from.clone();
        let pair = Pair::new(Settings::default(), Settings::default(), move |attempt| {
            capture.set(Some(attempt.from));
            Verdict::Accept
        });
        let relay = relay(pair.addr);
        let client = pair.dialer.connect(relay.addr, NAME, &pair.tls).await.unwrap();
        let handshake_from = seen_from.get().expect("handshake attempt recorded");
        // Wait for the server to receive the client's Finished and send HANDSHAKE_DONE
        // before migrating the UDP path (while accept() is still not polled).
        let _ = rt::timeout(Duration::from_millis(50), client.changed()).await;

        // Move the client to a new UDP port and flush a 1-RTT packet before calling accept().
        relay.network.moves.store(true, Ordering::Relaxed);
        while relay.network.moves.load(Ordering::Relaxed) {
            rt::sleep(Duration::from_millis(1)).await;
        }
        client.ping();
        let _ = rt::timeout(Duration::from_millis(20), client.changed()).await;
        rt::sleep(Duration::from_millis(50)).await;

        let server = pair.endpoint.accept().await.expect("not closed").expect("a whole handshake");
        assert_ne!(server.peer_addr(), handshake_from, "precondition: migration before accept must happen");
        assert_eq!(server.accepted_from(), handshake_from);
        assert_eq!(server.accepted_to(), pair.addr);
        drop(client);
    });
}

#[test]
fn one_address_cannot_fill_all_handshake_slots() {
    rt::block_on(async {
        let accepted = Rc::new(Cell::new(0usize));
        let count = accepted.clone();
        let settings = Settings {
            handshakes: 4,
            retry_from: 100,
            handshake_timeout: Duration::from_millis(350),
            ..Settings::default()
        };
        let client_settings = Settings {
            handshake_timeout: Duration::from_millis(350),
            ..Settings::default()
        };
        let Pair { endpoint, dialer, tls, addr } = Pair::new(settings, client_settings, move |_| {
            count.set(count.get() + 1);
            Verdict::Accept
        });
        let r = relay(addr);
        let dialer = Rc::new(dialer);
        let tls = Rc::new(tls);

        // Start 4 handshakes from one address whose replies are dropped so they stay unfinished.
        let mut tasks = Vec::new();
        for _ in 0..4 {
            let (d, t, to, net) = (dialer.clone(), tls.clone(), r.addr, r.network.clone());
            tasks.push(rt::spawn(async move {
                // Drop server responses by cutting the relay once the initial packet is in flight.
                let _ = d.connect(to, NAME, &t).await;
                let _ = net;
            }));
        }
        // Let the first packets reach the server, then drop all packets so handshakes stall.
        rt::sleep(Duration::from_millis(1)).await;
        r.network.loses_one_of.store(1, Ordering::Relaxed);
        rt::sleep(Duration::from_millis(50)).await;

        assert!(
            accepted.get() < 4,
            "one address filled all {} of 4 handshake slots",
            accepted.get()
        );
        for task in tasks {
            task.abort();
        }
        drop(endpoint);
    });
}

/// Who goes on with a connection that is over is told so, as often as the setting says.
#[test]
fn a_connection_that_nobody_knows_is_ended_as_often_as_allowed() {
    let told = |often: Option<u32>| {
        rt::block_on(async move {
            let pair = Pair::new(Settings { resets_per_second: often, ..Settings::default() }, Settings::default(), everybody);
            let network = relay(pair.addr);
            let client = pair.dialer.connect(network.addr, NAME, &pair.tls).await.unwrap();
            let server = pair.endpoint.accept().await.expect("not closed").expect("a whole handshake");
            rt::spawn(async { drop(echo(server).await) });
            assert_eq!(ask(&client, some_bytes(1000)).await.len(), 1000);
            rt::sleep(Duration::from_millis(100)).await;
            let of_client = network.network.last.lock().unwrap().clone();
            client.close(0, "");
            // The server remembers it for a few round trips.
            rt::sleep(Duration::from_millis(500)).await;
            let stranger = UdpSocket::bind("127.0.0.1:0").unwrap();
            stranger.set_nonblocking(true).unwrap();
            let mut count = 0;
            for _ in 0..5 {
                stranger.send_to(&of_client, pair.addr).unwrap();
                rt::sleep(Duration::from_millis(30)).await;
                count += usize::from(stranger.recv_from(&mut [0; 2000]).is_ok());
            }
            count
        })
    };
    assert_eq!((told(None), told(Some(1)), told(Some(1000))), (5, 1, 5));
}
