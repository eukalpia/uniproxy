//! A listener on several threads, behind a network that is not always kind.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use uniproxy_quic::{Dialer, Settings};
use uniproxy_rt::{self as rt, Runtime};

use crate::relay::relay;
use crate::support::{NAME, ask, echo, everybody, listener, some_bytes, tls};

const THREADS: usize = 4;

/// A server on four threads. Tells which of them have accepted a connection.
fn serve(tls: Arc<rustls::ServerConfig>) -> (SocketAddr, Arc<Mutex<HashSet<usize>>>) {
    let (tells, told) = mpsc::channel();
    let used = Arc::new(Mutex::new(HashSet::new()));
    let uses = used.clone();
    std::thread::spawn(move || {
        let listener = listener(THREADS, tls, Settings::default());
        tells.send(listener.local_addr()).unwrap();
        let serve = move |ctx| {
            let (listener, uses) = (listener.clone(), uses.clone());
            async move {
                let endpoint = listener.local(&ctx, everybody).unwrap();
                loop {
                    let connection = endpoint.accept().await.expect("not closed").expect("a whole handshake");
                    uses.lock().unwrap().insert(ctx.index);
                    rt::spawn(async { drop(echo(connection).await) });
                }
            }
        };
        Runtime::new(THREADS).run(serve).unwrap();
    });
    (told.recv().unwrap(), used)
}

#[test]
fn connections_spread_over_the_threads() {
    let (server_tls, client_tls) = tls();
    let (addr, used) = serve(server_tls);
    rt::block_on(async move {
        for i in 0..24 {
            // Every dialer has a port of its own.
            let dialer = Dialer::new(false, Settings::default()).unwrap();
            let tls = dialer.tls(client_tls.clone()).unwrap();
            let client = dialer.connect(addr, NAME, &tls).await.unwrap();
            let message = some_bytes(1000 * i);
            assert!(ask(&client, message.clone()).await == message);
        }
    });
    assert!(used.lock().unwrap().len() > 1, "one thread has taken all of them");
}

#[test]
fn a_client_whose_address_changes_goes_on() {
    let (server_tls, client_tls) = tls();
    let (addr, _) = serve(server_tls);
    let relay = relay(addr);
    rt::block_on(async move {
        let dialer = Dialer::new(false, Settings::default()).unwrap();
        let tls = dialer.tls(client_tls).unwrap();
        let client = dialer.connect(relay.addr, NAME, &tls).await.unwrap();
        // With four threads, some of the addresses belong to another thread than the first one.
        for _ in 0..8 {
            assert_eq!(ask(&client, b"hello".to_vec()).await, b"hello");
            relay.network.moves.store(true, Ordering::Relaxed);
            rt::sleep(Duration::from_millis(5)).await;
        }
        let message = some_bytes(300_000);
        assert!(ask(&client, message.clone()).await == message);
    });
}

#[test]
fn what_the_network_loses_is_sent_again() {
    let (server_tls, client_tls) = tls();
    let (addr, _) = serve(server_tls);
    let relay = relay(addr);
    relay.network.loses_one_of.store(15, Ordering::Relaxed);
    rt::block_on(async move {
        let dialer = Dialer::new(false, Settings::default()).unwrap();
        let tls = dialer.tls(client_tls).unwrap();
        let client = dialer.connect(relay.addr, NAME, &tls).await.unwrap();
        let message = some_bytes(300_000);
        assert!(ask(&client, message.clone()).await == message);
    });
}
