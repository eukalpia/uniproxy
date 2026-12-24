//! Two servers with the same sockets, one after another, as two processes have them at a reload.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use uniproxy_io::Sock;
use uniproxy_io::sock::{ListenOpts, udp_open};
use uniproxy_quic::generation::{Generation, Generations};
use uniproxy_quic::{Dialer, Listener, Lost, Settings};
use uniproxy_rt::{self as rt, Runtime, ThreadCtx};

use crate::relay::relay;
use crate::support::{NAME, ONLY, ask, echo, everybody, lost, some_bytes, tls, until};

const THREADS: usize = 2;

/// A server that takes new clients until it is told to stop, and then finishes with the old ones.
struct Server {
    addr: SocketAddr,
    clients: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
}

fn serve(socks: &[Sock], tls: Arc<rustls::ServerConfig>, generation: Generation) -> Server {
    let socks = socks.iter().map(|s| s.try_clone().unwrap()).collect();
    let listener = Listener::on(socks, THREADS, tls, Settings::default(), generation).unwrap();
    let server = Server { addr: listener.local_addr(), clients: Arc::default(), stop: Arc::default() };
    let (clients, stop) = (server.clients.clone(), server.stop.clone());
    listener.take_over();
    let run = move |ctx: ThreadCtx| {
        let (listener, clients, stop) = (listener.clone(), clients.clone(), stop.clone());
        async move {
            let endpoint = listener.local(&ctx, everybody).unwrap();
            while !stop.load(Ordering::Relaxed) {
                if let Ok(Some(Ok(connection))) = rt::timeout(Duration::from_millis(5), endpoint.accept()).await {
                    clients.fetch_add(1, Ordering::Relaxed);
                    rt::spawn(async { drop(echo(connection).await) });
                }
            }
            endpoint.close();
            while let Some(Ok(connection)) = endpoint.accept().await {
                clients.fetch_add(1, Ordering::Relaxed);
                rt::spawn(async { drop(echo(connection).await) });
            }
            drop(endpoint);
            std::future::pending::<()>().await;
        }
    };
    std::thread::spawn(move || Runtime::new(THREADS).run(run).unwrap());
    server
}

#[test]
fn connections_go_on_when_another_process_takes_the_sockets() {
    let (server_tls, client_tls) = tls();
    let socks = udp_open(([127, 0, 0, 1], 0).into(), THREADS, &ListenOpts::default()).unwrap();
    let mut master = Generations::default();
    let first = serve(&socks, server_tls.clone(), master.of_next_worker().unwrap());
    rt::block_on(async move {
        let connect = async |addr| {
            // Every dialer has a port of its own, so the clients are spread over the threads.
            let dialer = Dialer::new(false, Settings::default()).unwrap();
            let tls = dialer.tls(client_tls.clone()).unwrap();
            dialer.connect(addr, NAME, &tls).await.unwrap()
        };
        let mut old = Vec::new();
        for _ in 0..6 {
            old.push(connect(first.addr).await);
            assert_eq!(ask(old.last().unwrap(), b"before".to_vec()).await, b"before");
        }
        let second = serve(&socks, server_tls.clone(), master.of_next_worker().unwrap());
        assert_eq!(second.addr, first.addr);
        let new = connect(first.addr).await;
        first.stop.store(true, Ordering::Relaxed);
        let third = serve(&socks, server_tls, master.of_next_worker().unwrap());
        second.stop.store(true, Ordering::Relaxed);
        let message = some_bytes(300_000);
        for client in old.iter().chain([&new, &connect(first.addr).await]) {
            assert!(ask(client, message.clone()).await == message);
        }
        let clients = [&first, &second, &third].map(|s| s.clients.load(Ordering::Relaxed));
        assert!(clients.iter().sum::<usize>() == 8 && clients[0] >= 6 && clients[2] >= 1, "{clients:?}");
    });
}

/// One thread that serves until it is told to stop, and leaves nothing behind.
fn until_stopped(sock: Sock, tls: Arc<rustls::ServerConfig>, generation: Generation) -> (Arc<AtomicBool>, JoinHandle<()>) {
    let stop = Arc::new(AtomicBool::new(false));
    let stopped = stop.clone();
    let run = || async move {
        let listener = Listener::on(vec![sock], 1, tls, Settings::default(), generation).unwrap();
        listener.take_over();
        let endpoint = listener.local(&ONLY, everybody).unwrap();
        while !stopped.load(Ordering::Relaxed) {
            if let Ok(Some(Ok(connection))) = rt::timeout(Duration::from_millis(5), endpoint.accept()).await {
                rt::spawn(async { drop(echo(connection).await) });
            }
        }
    };
    (stop, std::thread::spawn(move || rt::block_on(run())))
}

#[test]
fn a_client_hears_that_the_process_with_its_connection_is_gone() {
    let (server_tls, client_tls) = tls();
    let sock = udp_open(([127, 0, 0, 1], 0).into(), 1, &ListenOpts::default()).unwrap().pop().unwrap();
    let relay = relay(uniproxy_io::sock::local_addr(&sock).unwrap());
    let mut master = Generations::default();
    let (stop, ended) = until_stopped(sock.try_clone().unwrap(), server_tls.clone(), master.of_next_worker().unwrap());
    rt::block_on(async move {
        let dialer = Dialer::new(false, Settings::default()).unwrap();
        let tls = dialer.tls(client_tls).unwrap();
        let client = dialer.connect(relay.addr, NAME, &tls).await.unwrap();
        assert_eq!(ask(&client, b"hello".to_vec()).await, b"hello");

        // The process ends without a word, as one that was killed.
        relay.network.loses_one_of.store(1, Ordering::Relaxed);
        stop.store(true, Ordering::Relaxed);
        ended.join().unwrap();
        // What it did say waits in a socket that the network gives up now.
        relay.network.moves.store(true, Ordering::Relaxed);
        while relay.network.moves.load(Ordering::Relaxed) {
            rt::sleep(Duration::from_millis(1)).await;
        }
        let (stop, ended) = until_stopped(sock, server_tls, master.of_next_worker().unwrap());
        relay.network.loses_one_of.store(0, Ordering::Relaxed);

        let asked = Instant::now();
        client.ping();
        let why = until(&client, lost).await;
        assert!(matches!(why, Lost::Failed(_)), "{why:?}");
        assert!(asked.elapsed() < Duration::from_secs(5), "{:?}", asked.elapsed());
        let client = dialer.connect(relay.addr, NAME, &tls).await.unwrap();
        assert_eq!(ask(&client, b"hello".to_vec()).await, b"hello");
        stop.store(true, Ordering::Relaxed);
        ended.join().unwrap();
    });
}
