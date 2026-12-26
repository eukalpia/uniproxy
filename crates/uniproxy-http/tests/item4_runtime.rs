//! `prefer_last_server` and `pool_max_conn` on HTTP routes, end to end.

use crate::support;

use support::*;
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

fn opts() -> HttpOptions {
    HttpOptions::default()
}

fn two_on_one_connection(addr: std::net::SocketAddr, n: usize) -> Vec<Vec<u8>> {
    let mut s = connect(addr);
    let mut pending = Vec::new();
    (0..n)
        .map(|_| {
            use std::io::Write;
            s.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
            read_resp(&mut s, &mut pending, false).unwrap().body
        })
        .collect()
}

#[test]
fn prefer_last_server_keeps_a_client_connection_on_its_server() {
    rt::block_on(async {
        let b0 = backend(|_| ok("b0"));
        let b1 = backend(|_| ok("b1"));
        let base = format!(
            "sites:\n  a.test:\n    to: [\"{}\", \"{}\"]\n    balance: round-robin\n    health: off\n",
            b0.addr, b1.addr
        );
        let plain = proxy(&base, opts());
        let sticky = proxy(&format!("{base}    prefer_last_server: true\n"), opts());
        let (rr, last) = client(move || (two_on_one_connection(plain, 4), two_on_one_connection(sticky, 4))).await;
        let distinct: std::collections::HashSet<_> = rr.iter().collect();
        assert_eq!(distinct.len(), 2, "round-robin alternates on one connection: {rr:?}");
        assert!(last.windows(2).all(|w| w[0] == w[1]), "prefer_last_server stays on one server: {last:?}");
    });
}

#[test]
fn an_ntlm_challenge_keeps_the_connection_on_its_server_without_prefer_last_server() {
    rt::block_on(async {
        let challenge = backend(|_| b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM\r\nContent-Length: 2\r\n\r\nb0".to_vec());
        let b1 = backend(|_| ok("b1"));
        let cfg = format!(
            "sites:\n  a.test:\n    to: [\"{}\", \"{}\"]\n    balance: round-robin\n    health: off\n",
            challenge.addr, b1.addr
        );
        let p = proxy(&cfg, opts());
        let seen = client(move || two_on_one_connection(p, 4)).await;
        assert!(seen.windows(2).all(|w| w[0] == w[1]), "after NTLM the connection stays on one server: {seen:?}");
        assert_eq!(seen[0], b"b0", "the first server asked for NTLM");
    });
}

/// A server with threads of its own that says its name, for `/slow` after a while.
fn named(name: &'static str) -> std::net::SocketAddr {
    use std::io::{BufRead, BufReader, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            std::thread::spawn(move || {
                let mut lines = BufReader::new(stream.try_clone().unwrap()).lines();
                while let Some(Ok(first)) = lines.next() {
                    while lines.next().is_some_and(|line| line.is_ok_and(|line| !line.is_empty())) {}
                    if first.starts_with("GET /slow") {
                        std::thread::sleep(std::time::Duration::from_millis(600));
                    }
                    if stream.write_all(&ok(name)).is_err() {
                        return;
                    }
                }
            });
        }
    });
    addr
}

/// `max-keep-alive-queue`
#[test]
fn a_client_waits_for_its_last_server_or_goes_to_another() {
    use std::io::Write;
    rt::block_on(async {
        for (limit, waits) in [("", true), ("    max_keep_alive_queue: 1\n", true), ("    max_keep_alive_queue: 0\n", false)] {
            let p = proxy(
                &format!(
                    "sites:\n  a.test:\n    to:\n      - {{ addr: \"{}\", max_connections: 1 }}\n      - {{ addr: \"{}\", max_connections: 1 }}\n    balance: round-robin\n    health: off\n    prefer_last_server: true\n{limit}",
                    named("s0"), named("s1")
                ),
                opts(),
            );
            let (first, slow, second) = client(move || {
                let ask = |s: &mut std::net::TcpStream, path: &str| s.write_all(format!("GET {path} HTTP/1.1\r\nHost: a.test\r\n\r\n").as_bytes()).unwrap();
                let hear = |s: &mut std::net::TcpStream| String::from_utf8(read_resp(s, &mut Vec::new(), false).unwrap().body).unwrap();
                let (mut own, mut other) = (connect(p), connect(p));
                ask(&mut own, "/");
                let first = hear(&mut own);
                // The turn of the other server, then that of this one, which it keeps busy.
                one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
                ask(&mut other, "/slow");
                std::thread::sleep(std::time::Duration::from_millis(150));
                ask(&mut own, "/");
                (first, hear(&mut other), hear(&mut own))
            })
            .await;
            assert_eq!(slow, first, "it was meant to keep the first server busy");
            assert_eq!(second == first, waits, "{limit:?}: {first}, then {second}");
        }
    });
}

#[test]
fn pool_max_conn_zero_opens_a_new_server_connection_every_time() {
    rt::block_on(async {
        let b = backend(|_| ok("b"));
        let cfg = format!("sites:\n  a.test:\n    to: [\"{}\"]\n    health: off\n    pool_max_conn: 0\n", b.addr);
        let p = proxy(&cfg, opts());
        client(move || {
            for _ in 0..3 {
                one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
            }
        })
        .await;
        assert_eq!(b.connections.get(), 3, "no idle connection is kept");
    });
}

/// `pool_max_conn: 1` keeps one idle server connection: of three that were idle at once, the
/// second wave reuses the kept one and opens two more.
#[test]
fn pool_max_conn_above_zero_keeps_that_many_idle_connections() {
    use std::io::Write;
    rt::block_on(async {
        let b = backend(|_| ok("b"));
        let cfg = format!("sites:\n  a.test:\n    to: [\"{}\"]\n    health: off\n    pool_max_conn: 1\n", b.addr);
        let p = proxy(&cfg, opts());
        let wave = move || {
            let mut conns: Vec<_> = (0..3).map(|_| connect(p)).collect();
            for c in conns.iter_mut() {
                c.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
            }
            for c in conns.iter_mut() {
                let mut pending = Vec::new();
                assert_eq!(read_resp(c, &mut pending, false).unwrap().body, b"b");
            }
        };
        client(move || {
            wave();
            wave();
        })
        .await;
        assert_eq!(b.connections.get(), 5, "one idle connection is kept, the second wave opens two");
    });
}

/// The limit that a server has itself, and none, are stronger than that of the route.
#[test]
fn a_server_has_its_own_limit_of_idle_connections() {
    rt::block_on(async {
        for (route, server, connections) in [(1, "pool_max_conn: -1", 1), (4, "pool_max_conn: 0", 3), (0, "weight: 1", 3)] {
            let b = backend(|_| ok("b"));
            let cfg = format!("sites:\n  a.test:\n    to: [{{addr: \"{}\", {server}}}]\n    health: off\n    pool_max_conn: {route}\n", b.addr);
            let p = proxy(&cfg, opts());
            client(move || (0..3).for_each(|_| assert_eq!(one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap().status, 200))).await;
            assert_eq!(b.connections.get(), connections, "{route} {server}");
        }
    });
}

/// `timeouts.connect` of a route: an address that answers nothing (TEST-NET-1) is given up long
/// before the 5s that a route has by default.
#[test]
fn the_connect_timeout_of_a_route_ends_a_connect_that_gets_no_answer() {
    rt::block_on(async {
        let cfg = "sites:\n  a.test:\n    to: [\"192.0.2.1:9\"]\n    health: off\n    retries: 0\n    timeouts: {connect: 300ms}\n";
        let p = proxy(cfg, opts());
        let (status, took) = client(move || {
            let from = std::time::Instant::now();
            let resp = one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
            (resp.status, from.elapsed())
        })
        .await;
        assert_eq!(status, 503);
        assert!(took < std::time::Duration::from_secs(3), "{took:?}");
    });
}
