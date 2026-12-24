//! `strict_max_connections`: connections that rest count as well, and make room for others.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use uniproxy_core::cut::Why;
use uniproxy_core::lb::{Algo, Pool, Server, ServerSpec};
use uniproxy_core::upstream::{Upstream, connect};
use uniproxy_rt as rt;

const LIMIT: Duration = Duration::from_secs(5);

/// A server that takes connections and says nothing.
fn silent() -> SocketAddr {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        let _all: Vec<_> = l.incoming().collect();
    });
    addr
}

fn strict(most: u32) -> Arc<Server> {
    let spec = ServerSpec { strict: true, max_connections: Some(most), ..ServerSpec::new(silent()) };
    Pool::with_limits(vec![spec], Algo::RoundRobin).servers()[0].clone()
}

/// How a connection fails that finds no place within a moment.
async fn turned_away(server: &Server) -> std::io::ErrorKind {
    connect(server, Duration::from_millis(30)).await.map(drop).unwrap_err().kind()
}

fn why(up: &Upstream) -> Option<Why> {
    up.fate().why()
}

#[test]
fn a_connection_that_rests_makes_room_for_the_next() {
    rt::block_on(async {
        let server = strict(2);
        let (a, b) = (connect(&server, LIMIT).await.unwrap(), connect(&server, LIMIT).await.unwrap());
        assert_eq!(turned_away(&server).await, std::io::ErrorKind::QuotaExceeded, "both are in use");
        assert!(a.rest() && b.rest(), "nobody needs their places now");
        b.serve(&server);

        let c = connect(&server, LIMIT).await.unwrap();
        assert_eq!((why(&a), why(&b), why(&c)), (Some(Why::Spared), None, None));
        assert_eq!(turned_away(&server).await, std::io::ErrorKind::QuotaExceeded);
        drop(b);
        connect(&server, LIMIT).await.unwrap();
    });
}

/// It was in use when somebody came who needs its place, and is not kept after that.
#[test]
fn a_connection_is_not_kept_while_somebody_waits() {
    rt::block_on(async {
        let server = strict(1);
        let a = connect(&server, LIMIT).await.unwrap();
        let next = {
            let server = server.clone();
            let (tell, told) = rt::channel();
            rt::spawn(async move { tell.send(connect(&server, LIMIT).await.is_ok()) });
            told
        };
        rt::sleep(Duration::from_millis(20)).await;
        assert!(!a.rest());
        assert_eq!(why(&a), Some(Why::Spared));
        assert_eq!(next.recv().await, Some(true), "although the old one has not been dropped yet");
    });
}

/// The resting connection is another thread's.
#[test]
fn threads_make_room_for_one_another() {
    let server = strict(1);
    let ((tell, is_open), (end, over)) = (mpsc::channel(), mpsc::channel::<()>());
    let other = std::thread::spawn({
        let server = server.clone();
        move || {
            rt::block_on(async move {
                let a = connect(&server, LIMIT).await.unwrap();
                assert!(a.rest());
                tell.send(()).unwrap();
                let begun = Instant::now();
                while over.try_recv().is_err() && begun.elapsed() < LIMIT {
                    rt::sleep(Duration::from_millis(5)).await;
                }
                why(&a)
            })
        }
    });
    is_open.recv().unwrap();
    rt::block_on(async { connect(&server, LIMIT).await.map(drop) }).unwrap();
    end.send(()).unwrap();
    assert_eq!(other.join().unwrap(), Some(Why::Spared));
}

/// `set maxconn server` counts for connections too.
#[test]
fn the_limit_can_be_changed() {
    rt::block_on(async {
        let server = strict(1);
        let _a = connect(&server, LIMIT).await.unwrap();
        assert_eq!(turned_away(&server).await, std::io::ErrorKind::QuotaExceeded);
        server.set_max_connections(2);
        let _b = connect(&server, LIMIT).await.unwrap();
        assert_eq!(turned_away(&server).await, std::io::ErrorKind::QuotaExceeded);
    });
}

/// Without the word each thread keeps what it likes.
#[test]
fn as_a_rule_only_requests_are_counted() {
    rt::block_on(async {
        let spec = ServerSpec { max_connections: Some(1), ..ServerSpec::new(silent()) };
        let server = Pool::with_limits(vec![spec], Algo::RoundRobin).servers()[0].clone();
        let (a, b) = (connect(&server, LIMIT).await.unwrap(), connect(&server, LIMIT).await.unwrap());
        assert!(a.rest() && b.rest());
        assert_eq!((why(&a), why(&b)), (None, None));
    });
}
