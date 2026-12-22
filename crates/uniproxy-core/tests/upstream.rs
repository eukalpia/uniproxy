//! Reaching a server whose name has several addresses.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use uniproxy_core::lb::{Addrs, Algo, Pool, Server, ServerSpec};
use uniproxy_core::upstream::connect;
use uniproxy_rt::{self as rt, TcpListener};

fn listener() -> (TcpListener, SocketAddr) {
    let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = l.local_addr().unwrap();
    (l, addr)
}

/// An address where nobody listens.
fn closed() -> SocketAddr {
    listener().1
}

fn server(first: SocketAddr, others: &[SocketAddr]) -> Arc<Server> {
    let spec = ServerSpec::new(Addrs { name: "app:80".into(), list: [&[first], others].concat() });
    Pool::with_limits(vec![spec], Algo::RoundRobin).servers()[0].clone()
}

const LIMIT: Duration = Duration::from_secs(2);

#[test]
fn the_address_that_answers_is_found_and_remembered() {
    rt::block_on(async {
        let (first, second) = (closed(), listener());
        let s = server(first, &[second.1]);
        let c = connect(&s, LIMIT).await.expect("the second address answers");
        assert_eq!((c.addr, c.tcp().peer_addr().unwrap()), (second.1, second.1));
        assert_eq!((s.name(), s.addr()), ("app:80", second.1));

        // Now the first address answers too, and the one that worked is asked first.
        let Ok(_back) = TcpListener::bind(first) else { return };
        let c = connect(&s, LIMIT).await.unwrap();
        assert_eq!(c.tcp().peer_addr().unwrap(), second.1);

        // The one that worked is gone: back to the first.
        drop(second);
        let c = connect(&s, LIMIT).await.unwrap();
        assert_eq!(c.tcp().peer_addr().unwrap(), first);
    });
}

#[test]
fn when_no_address_answers_the_reason_names_each() {
    rt::block_on(async {
        let (a, b) = (closed(), closed());
        let e = connect(&server(a, &[b]), LIMIT).await.err().expect("nobody listens");
        assert_eq!(e.kind(), std::io::ErrorKind::ConnectionRefused);
        let text = e.to_string();
        assert!(text.contains(&a.to_string()) && text.contains(&b.to_string()), "{text}");
        let e = connect(&server(a, &[]), LIMIT).await.err().expect("nobody listens");
        assert!(!e.to_string().contains(&a.to_string()), "one address needs no name: {e}");
    });
}

/// An address that swallows packets does not use up the time of the next.
#[test]
fn a_silent_address_leaves_time_for_the_others() {
    rt::block_on(async {
        // TEST-NET-1 (RFC 5737): no answer, or no route at all.
        let silent: SocketAddr = "192.0.2.1:9".parse().unwrap();
        let live = listener();
        let started = Instant::now();
        let c = connect(&server(silent, &[live.1]), Duration::from_millis(600)).await.expect("the live address answers");
        assert_eq!(c.tcp().peer_addr().unwrap(), live.1);
        assert!(started.elapsed() < Duration::from_millis(600));
    });
}
