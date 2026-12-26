//! A full gate turns HTTP/3 clients away, also one whose address has been shown by a Retry. Those that it has let
//! into QUIC already get their turn, or hear in time that they should go elsewhere.

use std::cell::Cell;
use std::io::Write;
use std::rc::Rc;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use crate::support;

use support::front3::front3;
use support::h3c::{Client, until};
use support::*;
use uniproxy_http::HttpOptions;
use uniproxy_h3::ErrorCode;
use uniproxy_quic::{Lost, Settings};
use uniproxy_rt as rt;

#[test]
fn a_client_that_has_shown_its_address_is_refused_by_a_full_gate() {
    rt::block_on(async {
        let b = backend(|_| ok("ok"));
        // One connection at a time, and every client is asked to show its address first.
        let yaml = format!(
            "limits: {{ max_connections: 1 }}\nlisten:\n  http3: on\n  acls: {{ here: \"src 127.0.0.1\" }}\n  quic_initial:\n      - \"send-retry if here\"\nsites:\n{}",
            site("a.test", b.addr)
        );
        let svc = service(&yaml, HttpOptions::default());
        let addr = front3(&svc, &["a.test"], None, Settings::default());
        let hasty = || Settings { handshake_timeout: Duration::from_millis(400), ..Settings::default() };
        // The first one takes the only place.
        let first = Client::connect(addr, "a.test").await;
        assert_eq!(first.read(first.send("GET", "a.test", "/", &[], None)).await.status, 200);
        // The second one is accepted by QUIC and waits for a place, so the gate is full.
        let _waiting = Client::connect_with(addr, "a.test", hasty()).await.expect("the second one is let into QUIC");
        // The third one has shown its address, and must not be let past the full gate.
        let third = Client::connect_with(addr, "a.test", hasty()).await;
        assert!(third.is_err(), "a client that is refused by a full gate is not let in");
    });
}

/// Answers `/slow` when it is told to, and the others at once.
fn slow_backend() -> (std::net::SocketAddr, mpsc::Sender<()>) {
    let (go, wait) = mpsc::channel();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let wait = std::sync::Arc::new(std::sync::Mutex::new(wait));
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            let wait = wait.clone();
            std::thread::spawn(move || {
                let mut head = [0; 4096];
                let n = std::io::Read::read(&mut s, &mut head).unwrap_or(0);
                if head[..n].starts_with(b"GET /slow ") {
                    wait.lock().unwrap().recv().unwrap();
                }
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok");
            });
        }
    });
    (addr, go)
}

fn of_one_place(server: std::net::SocketAddr) -> std::sync::Arc<uniproxy_http::HttpService> {
    service(&format!("limits: {{ max_connections: 1 }}\nsites:\n{}", site("a.test", server)), HttpOptions::default())
}

/// Nobody looks after a connection that waits: it must not do so for ever.
#[test]
fn a_client_that_waits_for_long_is_told_to_go_elsewhere() {
    rt::block_on(async {
        let (server, go) = slow_backend();
        let svc = of_one_place(server);
        let addr = front3(&svc, &["a.test"], None, Settings { admission_timeout: Duration::from_millis(400), ..Settings::default() });
        let busy = Client::connect(addr, "a.test").await;
        let slow = busy.send("GET", "a.test", "/slow", &[], None);
        rt::sleep(Duration::from_millis(100)).await;
        let waits = Client::connect(addr, "a.test").await;
        waits.send("GET", "a.test", "/", &[], None);
        let since = Instant::now();
        assert_eq!(waits.lost().await, Lost::Closed(ErrorCode::H3_NO_ERROR.0));
        assert!((Duration::from_millis(250)..Duration::from_secs(3)).contains(&since.elapsed()), "{:?}", since.elapsed());
        go.send(()).unwrap();
        assert_eq!(busy.read(slow).await.status, 200);
        busy.close();
        // The gate has forgotten the one that has gone.
        let next = Client::connect(addr, "a.test").await;
        assert_eq!(next.read(next.send("GET", "a.test", "/", &[], None)).await.status, 200);
    });
}

/// They come all at once, before anybody knows that there is no place.
#[test]
fn clients_that_waited_at_a_full_gate_get_their_turn() {
    const MANY: usize = 12;
    rt::block_on(async {
        let (server, go) = slow_backend();
        let svc = of_one_place(server);
        let addr = front3(&svc, &["a.test"], None, Settings::default());
        let busy = Client::connect(addr, "a.test").await;
        let slow = busy.send("GET", "a.test", "/slow", &[], None);
        rt::sleep(Duration::from_millis(100)).await;
        let (served, refused) = (Rc::new(Cell::new(0)), Rc::new(Cell::new(0)));
        for i in 0..MANY {
            let (served, refused) = (served.clone(), refused.clone());
            rt::spawn(async move {
                let Ok(c) = Client::connect_with(addr, "a.test", Settings::default()).await else {
                    return refused.set(refused.get() + 1); // it knows at once
                };
                // A browser asks for many things at a time.
                let asked: Vec<_> = (0..10).map(|n| c.send("GET", "a.test", &format!("/{i}-{n}"), &[("cookie", &"c".repeat(500))], None)).collect();
                for id in asked {
                    assert_eq!(c.read(id).await.status, 200);
                }
                c.close();
                served.set(served.get() + 1);
            });
        }
        rt::sleep(Duration::from_millis(1200)).await;
        assert_eq!(served.get(), 0);
        go.send(()).unwrap();
        assert_eq!(busy.read(slow).await.status, 200);
        busy.close();
        until("everybody is served", || served.get() + refused.get() == MANY).await;
        assert!(served.get() >= MANY / 2, "{} served, {} refused", served.get(), refused.get());
    });
}
