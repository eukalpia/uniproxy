//! Datagrams per second through the proxy.
//!
//! `cargo run --release -p uniproxy-core --example udp_rate [key=value]...`
//!
//! Without a first word all of it runs here, over the loopback: first the clients with the server, then with
//! the proxy between them. Over a real network, or a bridge between containers, the parts run by themselves,
//! with any proxy between them:
//!
//! - `udp_rate server at=0.0.0.0:9000 threads=2` sends back whatever comes;
//! - `udp_rate client at=10.0.0.2:53` asks and prints how many answers come in a second.
//!
//! The keys of a client: `seconds=5`, `bytes=64` of a datagram, `clients=8` (each a thread with a socket),
//! `window=16` datagrams on their way at once, and `fresh=true`: a new socket for each question, as clients of
//! DNS have it, so that the proxy has a new session each time. `threads=2` are those of the proxy, `responses=1`
//! is the setting of that name.

use std::collections::HashMap;
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use uniproxy_core::gate::{Gate, Global};
use uniproxy_core::lb::{Algo, Pool};
use uniproxy_core::meter::Meter;
use uniproxy_core::udp::{Listener, Settings, serve};
use uniproxy_io::sock::{self, ListenOpts};

struct Keys(HashMap<String, String>);

impl Keys {
    fn get<T: std::str::FromStr>(&self, key: &str, usual: T) -> T {
        self.0.get(key).and_then(|v| v.parse().ok()).unwrap_or(usual)
    }
}

/// Sends back whatever comes, on `threads` threads.
fn server(at: SocketAddr, threads: usize) -> SocketAddr {
    let socks = sock::udp_open(at, threads, &ListenOpts::default()).expect("the server listens");
    let addr = sock::local_addr(&socks[0]).expect("an address");
    for s in socks {
        let s = UdpSocket::from(std::os::fd::AsFd::as_fd(&s).try_clone_to_owned().expect("a socket"));
        s.set_nonblocking(false).expect("a socket");
        std::thread::spawn(move || {
            let mut buf = vec![0; 65_536];
            loop {
                if let Ok((n, from)) = s.recv_from(&mut buf) {
                    let _ = s.send_to(&buf[..n], from);
                }
            }
        });
    }
    addr
}

/// The proxy before `to`.
fn proxy(to: SocketAddr, keys: &Keys) -> SocketAddr {
    let threads = keys.get("threads", 2);
    let socks = sock::udp_open(([127, 0, 0, 1], 0).into(), threads, &ListenOpts::default()).expect("the proxy listens");
    let addr = sock::local_addr(&socks[0]).expect("an address");
    let pool = Pool::new(vec![(to, 1, false)], Algo::RoundRobin);
    let listener = Listener::new(Settings {
        gate: Gate::new("udp", 1 << 20, Global::new(1 << 20)),
        rules: None,
        stick: None,
        timeout: Duration::from_secs(5),
        responses: keys.0.get("responses").and_then(|n| n.parse().ok()),
        per_client: 1 << 20,
        threads,
        kin: None,
    });
    for (i, sock) in socks.into_iter().enumerate() {
        let (listener, pool) = (listener.clone(), pool.clone());
        std::thread::spawn(move || uniproxy_rt::block_on(async move { serve(sock, listener, i, pool.picker(i), Meter::default(), None).await }));
    }
    addr
}

/// Asks `at` for a while. Prints the answers in a second and what was lost.
fn client(name: &str, at: SocketAddr, keys: &Keys) {
    let (seconds, bytes, clients, window) = (keys.get("seconds", 5), keys.get("bytes", 64usize).max(8), keys.get("clients", 8), keys.get("window", 16u64));
    let fresh = keys.get("fresh", false);
    let (answers, lost) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
    let until = Instant::now() + Duration::from_secs(seconds);
    let open = move || {
        let any: SocketAddr = if at.is_ipv4() { ([0u8; 4], 0).into() } else { ([0u16; 8], 0).into() };
        let s = UdpSocket::bind(any).expect("a socket");
        s.connect(at).expect("a way there");
        s.set_read_timeout(Some(Duration::from_millis(100))).expect("a socket");
        s
    };
    let threads: Vec<_> = (0..clients)
        .map(|_| {
            let (answers, lost) = (answers.clone(), lost.clone());
            std::thread::spawn(move || {
                let (mut s, question, mut buf) = (open(), vec![7; bytes], vec![0; 65_536]);
                while Instant::now() < until {
                    let window = if fresh { 1 } else { window };
                    let sent = (0..window).filter(|_| s.send(&question).is_ok()).count() as u64;
                    let came = (0..sent).take_while(|_| s.recv(&mut buf).is_ok()).count() as u64;
                    answers.fetch_add(came, Ordering::Relaxed);
                    lost.fetch_add(window - came, Ordering::Relaxed);
                    if fresh {
                        s = open();
                    }
                }
            })
        })
        .collect();
    threads.into_iter().for_each(|t| t.join().expect("a client"));
    let (answers, lost) = (answers.load(Ordering::Relaxed), lost.load(Ordering::Relaxed));
    println!("{name}: {} answers/s, {lost} lost of {} ({bytes} bytes, {clients} clients)", answers / seconds, answers + lost);
}

fn main() {
    let mut words = std::env::args().skip(1).peekable();
    let part = words.next_if(|w| !w.contains('='));
    let keys = Keys(words.filter_map(|w| w.split_once('=').map(|(k, v)| (k.to_owned(), v.to_owned()))).collect());
    let loopback = SocketAddr::from(([127, 0, 0, 1], 0));
    match part.as_deref() {
        Some("server") => {
            println!("listening on {}", server(keys.get("at", loopback), keys.get("threads", 2)));
            loop {
                std::thread::park();
            }
        }
        Some("client") => client("client", keys.get("at", loopback), &keys),
        Some(other) => eprintln!("server or client, and not {other}"),
        None => {
            let to = server(loopback, keys.get("threads", 2));
            client("direct", to, &keys);
            client("through the proxy", proxy(to, &keys), &keys);
        }
    }
}
