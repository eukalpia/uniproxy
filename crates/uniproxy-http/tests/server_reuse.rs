//! Connections to a server are reused as far as its `max_reuse` and `pool_purge_delay` allow.

use crate::support;
use std::time::Duration;
use support::h2s::{H2Backend, h2_backend};
use support::*;
use uniproxy_h2conn::Event;
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

/// Sends `n` requests over one client connection and returns the status of each.
async fn requests(addr: std::net::SocketAddr, n: usize, pause: Option<Duration>) -> Vec<u16> {
    client(move || {
        let mut s = connect(addr);
        let mut pending = Vec::new();
        (0..n)
            .map(|_| {
                use std::io::Write;
                s.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
                let status = read_resp(&mut s, &mut pending, false).unwrap().status;
                if let Some(p) = pause {
                    std::thread::sleep(p);
                }
                status
            })
            .collect()
    })
    .await
}

/// max_reuse 1: the connection carries the first request and one more, then it is closed; the
/// third request opens a new one.
#[test]
fn max_reuse_closes_a_connection_after_that_many_requests() {
    rt::block_on(async {
        let b = backend(|_| ok("hi"));
        let p = proxy(&format!("sites:\n  a.test:\n    to: [{{addr: \"{}\", max_reuse: 1}}]\n", b.addr), HttpOptions::default());
        assert_eq!(requests(p, 3, None).await, [200, 200, 200]);
        assert_eq!(b.connections.get(), 2, "one reuse, then a new connection");
    });
}

/// max_reuse 0 is no keep-alive at all: every request has a connection of its own.
#[test]
fn max_reuse_zero_means_no_keep_alive() {
    rt::block_on(async {
        let b = backend(|_| ok("hi"));
        let p = proxy(&format!("sites:\n  a.test:\n    to: [{{addr: \"{}\", max_reuse: 0}}]\n", b.addr), HttpOptions::default());
        assert_eq!(requests(p, 3, None).await, [200, 200, 200]);
        assert_eq!(b.connections.get(), 3);
    });
}

/// Without max_reuse the connection is kept for all of them.
#[test]
fn without_max_reuse_the_connection_is_kept() {
    rt::block_on(async {
        let b = backend(|_| ok("hi"));
        let p = proxy(&format!("sites:\n  a.test:\n    to: [\"{}\"]\n", b.addr), HttpOptions::default());
        assert_eq!(requests(p, 3, None).await, [200, 200, 200]);
        assert_eq!(b.connections.get(), 1);
    });
}

/// pool_purge_delay 1s: an idle connection that waited longer is not reused.
#[test]
fn pool_purge_delay_ends_an_idle_connection_in_time() {
    rt::block_on(async {
        let b = backend(|_| ok("hi"));
        let p = proxy(
            &format!("sites:\n  a.test:\n    pool_purge_delay: 1s\n    to: [\"{}\"]\n", b.addr),
            HttpOptions::default(),
        );
        assert_eq!(requests(p, 1, Some(Duration::from_millis(1800))).await, [200]);
        assert_eq!(requests(p, 1, None).await, [200]);
        assert_eq!(b.connections.get(), 2, "the idle connection was too old");
    });
}

/// A proxy before a server of HTTP/2, with `max` among what is said of that.
fn before_h2(max: &str) -> (H2Backend, std::net::SocketAddr) {
    let b = h2_backend(|c, ev| {
        if let Some(Event::Request { stream, end_stream: true, .. }) = ev {
            c.answer(*stream, b"hi");
        }
    });
    let p = proxy(&format!("sites:\n  a.test:\n    health: off\n    to: [{{addr: \"h2c://{}\"{max}}}]\n", b.addr), HttpOptions::default());
    (b, p)
}

/// A shared connection of HTTP/2 keeps to it as well.
#[test]
fn max_reuse_ends_a_shared_connection_after_that_many_requests() {
    rt::block_on(async {
        for (max, connections) in [("", 1), (", max_reuse: 2", 3), (", max_reuse: 0", 7), (", max_reuse: 100", 1)] {
            let (b, p) = before_h2(max);
            assert_eq!(requests(p, 7, None).await, [200; 7], "{max}");
            assert_eq!(b.connections.get(), connections, "{max}");
        }
    });
}

/// Many at once are all answered, on as many connections as that takes and not one after the other.
#[test]
fn a_burst_spreads_over_connections_that_are_of_little_use_each() {
    rt::block_on(async {
        for (max, least) in [(", max_reuse: 1", 10), (", max_reuse: 0", 20)] {
            let (b, p) = before_h2(max);
            let all = client(move || {
                let mut c = support::h2c::Client::connect(p);
                let ids: Vec<u32> = (0..20).map(|_| c.send("GET", "a.test", "/", &[], None)).collect();
                ids.into_iter().map(|id| c.read(id).status).collect::<Vec<_>>()
            })
            .await;
            assert_eq!(all, [200; 20], "{max}");
            assert!((least..=20).contains(&b.connections.get()), "{max}: {}", b.connections.get());
        }
    });
}

/// An answer without a body that speaks of chunks all the same: they may still be on their way, and are not the next
/// answer.
#[test]
fn what_may_follow_an_answer_without_a_body_is_nobodys_answer() {
    use support::origin::{Step, origin};
    rt::block_on(async {
        let b = origin(|head, _| {
            if head.starts_with("GET /none ") {
                return vec![Step::Send(b"HTTP/1.1 204 No Content\r\ntransfer-encoding: chunked\r\n\r\n".to_vec()), Step::Wait(30), Step::Send(b"0\r\n\r\n".to_vec())];
            }
            vec![Step::Send(ok("page"))]
        });
        let p = proxy(&format!("sites:\n{}", site("a.test", b.addr)), HttpOptions::default());
        client(move || {
            for _ in 0..5 {
                let none = one(p, b"GET /none HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
                assert_eq!((none.status, none.header("transfer-encoding")), (204, None));
                // (At once: the rest of the first answer is still on its way.)
                assert_eq!(one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").map(|r| r.body), Some(b"page".to_vec()));
            }
        })
        .await;
    });
}
