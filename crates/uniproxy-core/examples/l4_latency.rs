//! How evenly the L4 proxy serves many busy connections: one proxy thread, `CONNS` clients that
//! each send a request as soon as the last answer is there. Prints the time to the first answer
//! and the longest pause of a connection, as percentiles over the connections.
//!
//! `cargo run --release -p uniproxy-core --example l4_latency [connections] [seconds]`

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::rc::Rc;
use std::sync::mpsc::channel;
use std::time::{Duration, Instant};

use uniproxy_core::lb::{Algo, Pool};
use uniproxy_core::tcp::{TcpProxyConfig, serve};
use uniproxy_rt::Runtime;

fn config() -> TcpProxyConfig {
    TcpProxyConfig {
            stick: None,
        connect_timeout: Duration::from_secs(5),
        queue_timeout: Duration::from_secs(5),
        patience: Duration::from_secs(30).into(),
        retries: 1,
        abort_on_close: false,
        accept_proxy: false,
        tls: None,
        gate: uniproxy_core::gate::Gate::new("bench", 100_000, uniproxy_core::gate::Global::new(100_000)),
        proxy_header_timeout: Duration::from_secs(5),
        rules: None,
        server_opts: Default::default(),
    }
}

/// Answers every 100 bytes with 160.
fn backend() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            let _ = s.set_nodelay(true);
            std::thread::Builder::new()
                .stack_size(64 * 1024)
                .spawn(move || {
                    let mut b = [0u8; 100];
                    while s.read_exact(&mut b).is_ok() && s.write_all(&[7; 160]).is_ok() {}
                })
                .unwrap();
        }
    });
    addr
}

fn main() {
    let mut args = std::env::args().skip(1).map(|a| a.parse::<u64>().expect("a number"));
    let (conns, secs) = (args.next().unwrap_or(256), args.next().unwrap_or(3));
    let server = backend();
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        let rt = Runtime::new(1);
        let l = rt.listen("127.0.0.1:0".parse().unwrap()).unwrap();
        tx.send(l.local_addr().inet().unwrap()).unwrap();
        let pool = Pool::new(vec![(server, 1, false)], Algo::RoundRobin);
        rt.run(move |ctx| {
            let (l, pool) = (l.clone(), pool.clone());
            async move { serve(l.local(&ctx), pool.picker(ctx.index), Rc::new(config()), Default::default(), None).await }
        })
        .unwrap();
    });
    let proxy = rx.recv().unwrap();
    let clients: Vec<_> = (0..conns)
        .map(|_| {
            std::thread::Builder::new()
                .stack_size(64 * 1024)
                .spawn(move || {
                    let begin = Instant::now();
                    let mut s = TcpStream::connect(proxy).unwrap();
                    s.set_nodelay(true).unwrap();
                    let (mut b, mut n, mut worst, mut first) = ([0u8; 160], 0u64, Duration::ZERO, Duration::ZERO);
                    while begin.elapsed() < Duration::from_secs(secs) {
                        let sent = Instant::now();
                        s.write_all(&[1; 100]).unwrap();
                        s.read_exact(&mut b).unwrap();
                        match n {
                            0 => first = begin.elapsed(),
                            _ => worst = worst.max(sent.elapsed()),
                        }
                        n += 1;
                    }
                    (first, worst, n)
                })
                .unwrap()
        })
        .collect();
    let all: Vec<_> = clients.into_iter().map(|c| c.join().unwrap()).collect();
    let show = |name: &str, mut v: Vec<Duration>| {
        v.sort();
        let at = |p: usize| v[(v.len() - 1) * p / 100];
        println!("{name}: p50 {:?}, p90 {:?}, p99 {:?}, max {:?}", at(50), at(90), at(99), at(100));
    };
    println!("{} exchanges a second", all.iter().map(|a| a.2).sum::<u64>() / secs);
    show("first answer", all.iter().map(|a| a.0).collect());
    show("longest pause", all.iter().map(|a| a.1).collect());
}
