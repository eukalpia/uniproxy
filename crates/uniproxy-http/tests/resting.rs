//! When all places are taken, connections that only rest make room for new clients.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

use crate::support::h2c::Client;
use crate::support::{backend, client, closed, connect, counting_backend, front, ok, one, read_resp, service, site};

const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n";

fn yaml(most: usize, server: SocketAddr) -> String {
    format!("limits: {{ max_connections: {most} }}\nsites:\n{}", site("a.test", server))
}

fn asks(s: &mut TcpStream) -> Option<u16> {
    s.write_all(GET).ok()?;
    read_resp(s, &mut Vec::new(), false).map(|r| r.status)
}

/// Whether the connection is still open: nothing comes, and it does not end.
fn is_open(s: &mut TcpStream) -> bool {
    s.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
    let r = s.read(&mut [0u8; 1]);
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    matches!(r, Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut))
}

#[test]
fn the_one_that_has_rested_longest_makes_room() {
    rt::block_on(async {
        let b = backend(|_| ok("hi"));
        let svc = service(&yaml(3, b.addr), HttpOptions::default());
        let p = front(&svc, None);
        client(move || {
            // The first never says anything, the others rest after a request.
            let mut silent = connect(p);
            std::thread::sleep(Duration::from_millis(100));
            let (mut second, mut third) = (connect(p), connect(p));
            assert_eq!(asks(&mut second), Some(200));
            std::thread::sleep(Duration::from_millis(100));
            assert_eq!(asks(&mut third), Some(200));
            let began = Instant::now();
            let mut fourth = connect(p);
            assert_eq!(asks(&mut fourth), Some(200));
            assert!(began.elapsed() >= Duration::from_millis(500), "nobody has rested for a second yet");
            assert!(closed(&mut silent));
            assert!(is_open(&mut second) && is_open(&mut third) && is_open(&mut fourth), "one place was needed");
            assert_eq!(asks(&mut second), Some(200), "it goes on");
        })
        .await;
        assert_eq!(svc.global().evicted(), 1);
    });
}

#[test]
fn a_request_on_its_way_keeps_its_place() {
    rt::block_on(async {
        let slow = counting_backend(Duration::from_millis(1500)).0;
        let svc = service(&yaml(1, slow), HttpOptions::default());
        let p = front(&svc, None);
        client(move || {
            let mut first = connect(p);
            first.write_all(GET).unwrap();
            std::thread::sleep(Duration::from_millis(100));
            let waits = std::thread::spawn(move || {
                let mut s = connect(p);
                s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
                asks(&mut s)
            });
            assert_eq!(read_resp(&mut first, &mut Vec::new(), false).map(|r| r.status), Some(200), "not cut off");
            // Now it rests, and the other one gets its place in a while.
            assert!(closed(&mut first));
            assert_eq!(waits.join().unwrap(), Some(200));
        })
        .await;
        assert_eq!(svc.global().evicted(), 1);
    });
}

#[test]
fn an_http2_client_is_told_before() {
    rt::block_on(async {
        let b = backend(|_| ok("hi"));
        let svc = service(&yaml(1, b.addr), HttpOptions::default());
        let p = front(&svc, None);
        client(move || {
            let mut c = Client::connect(p);
            let id = c.send("GET", "a.test", "/", &[], None);
            assert_eq!(c.read(id).status, 200);
            let mut next = connect(p);
            assert_eq!(asks(&mut next), Some(200));
            let mut rest = Vec::new();
            c.s.read_to_end(&mut rest).unwrap(); // no reset
            // GOAWAY: type 7 on stream 0, after the length; the last stream served, NO_ERROR.
            let goaway = [0, 0, 8, 7, 0, 0, 0, 0, 0, 0, 0, 0, id as u8, 0, 0, 0, 0];
            assert!(rest.windows(goaway.len()).any(|w| w == goaway), "{rest:?}");
        })
        .await;
        assert_eq!(svc.global().evicted(), 1);
    });
}

/// Many clients that say nothing, and one that has a request.
#[test]
fn silent_clients_do_not_keep_the_others_out() {
    rt::block_on(async {
        let b = backend(|_| ok("hi"));
        let svc = service(&yaml(128, b.addr), HttpOptions::default());
        let p = front(&svc, None);
        client(move || {
            let silent: Vec<TcpStream> = (0..200).map(|_| connect(p)).collect();
            let began = Instant::now();
            for _ in 0..5 {
                assert_eq!(one(p, GET).map(|r| r.status), Some(200));
            }
            assert!(began.elapsed() < Duration::from_secs(5), "sooner than their time to send a head runs out: {:?}", began.elapsed());
            drop(silent);
        })
        .await;
        assert!(svc.global().evicted() >= 72);
    });
}
