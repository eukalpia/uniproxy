//! What the statistics say of the TCP listeners and of the servers behind them.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream as StdStream};
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use uniproxy_config::model::RuleText;
use uniproxy_core::gate::{Gate, Global};
use uniproxy_core::lb::{Algo, Pool};
use uniproxy_core::meter::{Listener, Meters};
use uniproxy_core::tcp::{TcpProxyConfig, serve};
use uniproxy_core::tcp_rules::TcpRules;
use uniproxy_rt::{self as rt, LocalAccept, TcpListener};
use uniproxy_stats::Snapshot;

/// Sends `answer` to every connection, at once.
fn server(answer: &'static [u8]) -> SocketAddr {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || l.incoming().for_each(|s| s.unwrap().write_all(answer).unwrap()));
    addr
}

/// An address where nothing listens: the system gives port 1 to nobody, not to a test that runs at
/// the same time either.
fn dead() -> SocketAddr {
    ([127, 0, 0, 1], 1).into()
}

/// Lets `clients` connect one after the other and read to the end; then the statistics.
fn after(clients: usize, servers: Vec<SocketAddr>, rules: &[&str], accept_proxy: bool) -> Snapshot {
    let rule = |t: &&str| RuleText { text: t.to_string(), file: "t.yaml".into(), line: 1, col: 1 };
    let rules: Vec<_> = rules.iter().map(rule).collect();
    let cfg = TcpProxyConfig {
            stick: None,
        connect_timeout: Duration::from_secs(2),
        queue_timeout: Duration::from_secs(2),
        patience: Duration::from_secs(5).into(),
        retries: 3,
        abort_on_close: false,
        accept_proxy: accept_proxy.into(),
        tls: None,
        gate: Gate::new("t", 100, Global::new(100)),
        proxy_header_timeout: Duration::from_secs(2),
        rules: TcpRules::compile(&[], &rules, Default::default()).unwrap().map(Arc::new),
    };
    rt::block_on(async move {
        let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = l.local_addr().unwrap();
        let pool = Pool::new(servers.into_iter().map(|a| (a, 1, false)).collect(), Algo::RoundRobin);
        let gate = Gate::new("db", 100, Global::new(100));
        let listener = Listener { name: "db".into(), pool: pool.clone(), gate, number: 2, guid: None, routes: Vec::new(), socket: None, filters: Arc::default() };
        let meters = Meters::new(vec![listener], 1).unwrap();
        let meter = meters.of_thread(0).remove(0);
        rt::spawn(serve(LocalAccept::Own(l), pool.picker(0), Rc::new(cfg), meter, None));
        let done = std::thread::spawn(move || {
            for _ in 0..clients {
                // One that is turned away at once may hear so before it is told that it is connected.
                let Ok(mut c) = StdStream::connect(addr) else { continue };
                let _ = c.write_all(b"hello");
                let _ = c.shutdown(std::net::Shutdown::Write);
                let _ = c.read_to_end(&mut Vec::new());
            }
        });
        let overview = meters.overview();
        while !done.is_finished() || overview.snapshot().frontends[0].connections_current > 0 {
            rt::sleep(Duration::from_millis(2)).await;
        }
        overview.snapshot()
    })
}

#[test]
fn bytes_and_sessions_are_counted_for_the_listener_and_its_server() {
    let snap = after(3, vec![server(b"welcome")], &[], false);
    let (front, back, server) = (&snap.frontends[0], &snap.backends[0], &snap.servers[0]);
    assert_eq!((front.connections_total, front.denied, front.errors), (3, 0, 0));
    assert_eq!(front.bytes_out, 21);
    for t in [&back.traffic, &server.traffic] {
        assert_eq!((t.sessions_total, t.sessions_current, t.connect_errors, t.bytes_out), (3, 0, 0, 21));
        assert_eq!((t.connect_time.count(), t.total_time.count()), (3, 3));
    }
}

#[test]
fn a_server_that_is_not_reached_has_errors_and_no_sessions() {
    let snap = after(4, vec![dead(), server(b"x")], &[], false);
    let (gone, alive) = (&snap.servers[0].traffic, &snap.servers[1].traffic);
    assert_eq!((gone.sessions_total, alive.sessions_total, alive.connect_errors), (0, 4, 0));
    assert!(gone.connect_errors > 0 && gone.retries == gone.connect_errors, "{gone:?}");
}

/// `cli_abrt` and `srv_abrt`.
#[test]
fn who_broke_a_connection_is_counted() {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    // To close with something unread is a reset.
    std::thread::spawn(move || l.incoming().for_each(|s| drop(s.unwrap().peek(&mut [0]))));
    let snap = after(2, vec![addr], &[], false);
    for t in [&snap.backends[0].traffic, &snap.servers[0].traffic] {
        assert_eq!((t.server_aborts, t.client_aborts, t.sessions_total), (2, 0, 2));
    }
}

/// The last attempt is not followed by another, so it is an error and no retry.
#[test]
fn the_last_failure_is_not_a_retry() {
    let dead_servers = (0..4).map(|_| dead()).collect();
    let t = &after(1, dead_servers, &[], false).backends[0].traffic;
    assert_eq!((t.connect_errors, t.retries, t.sessions_total), (4, 3, 0));
}

#[test]
fn clients_that_are_turned_away_are_counted_as_denied_or_as_errors() {
    let denied = after(2, vec![server(b"x")], &["connection reject"], false);
    assert_eq!((denied.frontends[0].denied, denied.backends[0].traffic.sessions_total), (2, 0));
    let no_header = after(2, vec![server(b"x")], &[], true);
    assert_eq!((no_header.frontends[0].errors, no_header.backends[0].traffic.sessions_total), (2, 0));
}
