//! `idle_ping`: a peer of HTTP/2 that has been silent for a while is asked whether it is still there.

use crate::support;

use std::cell::Cell;
use std::io::Write;
use std::net::SocketAddr;
use std::rc::Rc;
use std::time::{Duration, Instant};

use support::h2c::Client;
use support::h2s::{H2Backend, H2Conn, h2_backend};
use support::*;
use uniproxy_h2conn::Event;
use uniproxy_http::{Entrance, HttpOptions, Worker, serve_http_with};
use uniproxy_rt::{self as rt, LocalAccept, TcpListener};

const EVERY: Duration = Duration::from_millis(40);

/// A server that answers every request. On its first connection it says nothing more after that, if
/// `falls_silent`, although it stays open.
fn server(falls_silent: bool) -> H2Backend {
    let since = Rc::new(Cell::new(None));
    h2_backend(move |c: &mut H2Conn, ev| {
        if let Some(Event::Request { stream, .. }) = ev {
            c.answer(*stream, b"hi");
            since.set(since.get().or(Some(Instant::now())));
        }
        if falls_silent && c.number == 0 && since.get().is_some_and(|t| t.elapsed() > EVERY / 2) {
            c.h2.consume_output(c.h2.pending_output().len());
        }
    })
}

/// Two requests with a pause that is long enough for several questions. What the second one gets, and
/// after what time.
async fn two_requests(b: &H2Backend, ping: &str) -> (Option<u16>, Duration) {
    let p = proxy(&format!("sites:\n  a.test:\n    timeouts: {{ request: 300ms }}\n    to: [{{addr: \"{}\", http2: true{ping}}}]\n", b.addr), HttpOptions::default());
    client(move || {
        assert_eq!(get_host(p, "a.test"), Some(200));
        std::thread::sleep(EVERY * 10);
        let begun = Instant::now();
        (get_host(p, "a.test"), begun.elapsed())
    })
    .await
}

#[test]
fn a_server_that_answers_keeps_its_connection() {
    rt::block_on(async {
        let b = server(false);
        assert_eq!(two_requests(&b, ", idle_ping: 40ms").await.0, Some(200));
        assert_eq!(b.connections.get(), 1);
    });
}

#[test]
fn a_server_that_is_gone_is_found_out_before_the_next_request() {
    rt::block_on(async {
        let b = server(true);
        assert_eq!(two_requests(&b, ", idle_ping: 40ms").await.0, Some(200));
        assert_eq!(b.connections.get(), 2);

        let b = server(true);
        let (status, _) = two_requests(&b, "").await;
        assert_eq!((status, b.connections.get()), (Some(504), 1), "without the question that takes a request");
    });
}

/// The proxy with `idle_ping` for its clients.
fn front_that_asks(backend: SocketAddr, idle: &str) -> SocketAddr {
    let svc = service(&format!("limits: {{ keepalive_timeout: {idle} }}\nsites:\n{}", site("a.test", backend)), HttpOptions::default());
    let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = l.local_addr().unwrap();
    let own = Entrance { idle_ping: Some(EVERY), ..Entrance::default() };
    rt::spawn(serve_http_with(LocalAccept::Own(l), Rc::new(Worker::new(svc, 0, None)), own));
    addr
}

/// How long the proxy leaves the connection of a client open that has had one answer. `answers`: it
/// acknowledges every PING.
async fn stays(p: SocketAddr, answers: bool) -> Duration {
    client(move || {
        let mut c = Client::connect(p);
        let id = c.send("GET", "a.test", "/", &[], None);
        assert_eq!(c.read(id).status, 200);
        let begun = Instant::now();
        assert!(if answers { c.answers_until_closed() } else { c.closed() });
        begun.elapsed()
    })
    .await
}

/// Only a request shows that a client needs its connection. One that says a little now and then would
/// hold it for ever.
#[test]
fn a_client_that_only_makes_noise_is_let_go() {
    rt::block_on(async {
        let b = backend(|_| ok("hi"));
        let yaml = |keep: &str| format!("limits: {{ keepalive_timeout: {keep}, header_timeout: 500ms }}\nsites:\n{}", site("a.test", b.addr));
        for (keep, asks) in [("500ms", true), ("60s", false)] {
            let p = proxy(&yaml(keep), HttpOptions::default());
            let stayed = client(move || {
                let mut c = Client::connect(p);
                if asks {
                    let id = c.send("GET", "a.test", "/", &[], None);
                    assert_eq!(c.read(id).status, 200);
                }
                // A PING every 50 ms, until nobody takes it.
                let begun = Instant::now();
                let ping = [&[0, 0, 8, 6, 0, 0, 0, 0, 0][..], b"01234567"].concat();
                while begun.elapsed() < Duration::from_secs(10) && c.s.write_all(&ping).is_ok() {
                    std::thread::sleep(Duration::from_millis(50));
                }
                begun.elapsed()
            })
            .await;
            assert!(stayed >= Duration::from_millis(400) && stayed < Duration::from_secs(5), "{keep}: {stayed:?}");
        }
    });
}

#[test]
fn a_client_that_is_gone_is_let_go_and_one_that_answers_is_not() {
    rt::block_on(async {
        let b = backend(|_| ok("hi"));
        let p = front_that_asks(b.addr, "30s");
        let silent = stays(p, false).await;
        // (The time began when the request came, which is a while ago on a busy machine.)
        assert!(silent >= EVERY / 2 && silent < Duration::from_secs(4), "{silent:?}");
        // One that answers stays until the time for the next request is up, and not longer for its
        // answers.
        let p = front_that_asks(b.addr, "600ms");
        let answers = stays(p, true).await;
        assert!(answers >= Duration::from_millis(500) && answers < Duration::from_secs(4), "{answers:?}");
    });
}
