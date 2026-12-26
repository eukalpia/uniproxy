//! The connection of a health check: one that stays open for the next check (`health.reuse`), the protocols
//! that its TLS offers (`health.alpn`), and a port that an expression gives (`health.port_expr`).

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::support;

use support::h2s::{H2Seen, h2_backend, h2_serve};
use support::*;
use uniproxy_core::lb::Server;
use uniproxy_h2conn::Event;
use uniproxy_http::HttpOptions;
use uniproxy_rt::{self as rt, TcpListener};
use uniproxy_tls::{CertStore, TlsStream, server_config};

/// The server of a site whose checks run.
fn checked(to: &str, health: &str, more: &str) -> Arc<Server> {
    let svc = service(&format!("sites:\n  a.test:\n    to: [\"{to}\"]\n    health: {{every: 10ms, fall: 1, rise: 1, init_state: down, {health}}}\n{more}"), HttpOptions::default());
    check_servers(&svc);
    svc.pools().next().unwrap().servers()[0].clone()
}

async fn until(what: &str, done: impl Fn() -> bool) {
    let began = Instant::now();
    while !done() {
        assert!(began.elapsed() < Duration::from_secs(10), "{what}");
        rt::sleep(Duration::from_millis(2)).await;
    }
}

fn answered(n: usize) -> impl Fn(&Backend) -> bool {
    move |b| b.seen.borrow().len() >= n
}

#[test]
fn a_check_that_reuses_its_connection_makes_one() {
    let chunked = || b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n".to_vec();
    for (health, answer) in [
        ("path: /up, reuse: true", ok("well")),
        ("path: /up, reuse: true, expect: [{string: b}]", chunked()),
        ("path: /up, reuse: true", chunked()),
        ("path: /up, reuse: true", b"HTTP/1.1 204 No Content\r\n\r\n".to_vec()),
        ("path: /up, reuse: true, method: HEAD", b"HTTP/1.1 200 OK\r\ncontent-length: 50\r\n\r\n".to_vec()),
    ] {
        rt::block_on(async move {
            let b = backend(move |_| answer.clone());
            let server = checked(&b.addr.to_string(), health, "");
            until(health, || answered(10)(&b)).await;
            assert!(server.is_up(), "{health}");
            assert_eq!(b.connections.get(), 1, "{health}");
            assert!(b.seen.borrow().iter().all(|s| s.header("connection").is_none()));
        });
    }
}

/// What does not say where it ends, or that it ends, is not used again; and nobody asked for that without
/// `reuse`. No server is down for it.
#[test]
fn a_connection_that_ends_with_its_answer_is_no_failure() {
    for (health, answer) in [
        ("path: /up", ok("well")),
        ("path: /up, reuse: true", b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".to_vec()),
        ("path: /up, reuse: true, version: HTTP/1.0", ok("well")),
        ("path: /up, reuse: true", b"HTTP/1.0 200 OK\r\ncontent-length: 0\r\n\r\n".to_vec()),
        ("path: /up, reuse: true", [b"HTTP/1.1 200 OK\r\ncontent-length: 70000\r\n\r\n".to_vec(), vec![b'x'; 70000]].concat()),
        ("path: /up, reuse: true", [ok("well"), b"more than was said".to_vec()].concat()),
    ] {
        rt::block_on(async move {
            let b = backend(move |_| answer.clone());
            let server = checked(&b.addr.to_string(), health, "");
            until(health, || answered(5)(&b)).await;
            assert!(server.is_up(), "{health}");
            assert!(b.connections.get() >= 5, "{health}: {}", b.connections.get());
        });
    }
}

/// The server may close it at any time, also with the next request on its way. A new connection decides; and
/// an answer that is there counts as it is.
#[test]
fn a_kept_connection_that_is_gone_says_nothing_of_the_server() {
    rt::block_on(async {
        let turn = Rc::new(Cell::new(0));
        let failed = Rc::new(Cell::new(false));
        let b = backend({
            let (turn, failed) = (turn.clone(), failed.clone());
            move |_| {
                turn.set(turn.get() + 1);
                match (failed.get(), turn.get() % 2) {
                    (true, _) => b"HTTP/1.1 500 No\r\ncontent-length: 0\r\n\r\n".to_vec(),
                    (false, 1) => ok("well"),
                    (false, _) => Vec::new(), // it closes instead of an answer
                }
            }
        });
        let server = checked(&b.addr.to_string(), "path: /up, reuse: true", "");
        until("up", || turn.get() > 0 && server.is_up()).await;
        while turn.get() < 12 {
            assert!(server.is_up(), "after {} requests", turn.get());
            rt::sleep(Duration::from_millis(1)).await;
        }
        failed.set(true);
        until("down", || !server.is_up()).await;
        let made = b.connections.get();
        let asked = turn.get();
        until("asked again", || turn.get() >= asked + 5).await;
        assert!(b.connections.get() <= made + 1, "a bad answer is an answer: its connection is kept as well");
    });
}

#[test]
fn a_check_over_http2_keeps_its_connection_too() {
    rt::block_on(async {
        let b = h2_backend(|c, ev| {
            if let Some(Event::Request { stream, end_stream: true, .. }) = ev {
                c.answer(*stream, b"well");
            }
        });
        let server = checked(&b.addr.to_string(), "path: /up, h2: true, reuse: true", "");
        until("ten requests", || b.seen.borrow().len() >= 10).await;
        assert!(server.is_up());
        assert_eq!(b.connections.get(), 1);
    });
}

/// The server chooses among what the check offers, and the check speaks what it has chosen.
#[test]
fn the_server_chooses_from_the_alpn_of_the_check() {
    let ck = rcgen::generate_simple_self_signed(vec!["backend.internal".to_string()]).unwrap();
    let dir = std::env::temp_dir().join(format!("uniproxy-health-alpn-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("ca.pem"), ck.cert.pem()).unwrap();
    for (knows, offers, chosen) in [
        (&[&b"h2"[..], b"http/1.1"][..], "h2,http/1.1", "h2"),
        (&[&b"http/1.1"[..]][..], "h2,http/1.1", "http/1.1"),
        (&[&b"h2"[..], b"http/1.1"][..], "http/1.1", "http/1.1"),
        (&[&b"other/1"[..], b"http/1.1"][..], "http/1.0,other/1", "other/1"),
    ] {
        let mut store = CertStore::new();
        store.add_pem(ck.cert.pem().as_bytes(), ck.signing_key.serialize_pem().as_bytes()).unwrap();
        let tls = server_config(Arc::new(store), knows).unwrap();
        rt::block_on(async {
            let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
            let addr = l.local_addr().unwrap();
            let seen: Rc<RefCell<Vec<H2Seen>>> = Rc::default();
            let agreed: Rc<RefCell<Vec<Vec<u8>>>> = Rc::default();
            let (seen2, agreed2) = (seen.clone(), agreed.clone());
            rt::spawn(async move {
                while let Ok((tcp, _)) = l.accept().await {
                    let (tls, seen, agreed) = (tls.clone(), seen2.clone(), agreed2.clone());
                    rt::spawn(async move {
                        let Ok(s) = TlsStream::accept(tcp, tls, Duration::from_secs(5)).await else { return };
                        agreed.borrow_mut().push(s.alpn().unwrap_or_default().to_vec());
                        if s.alpn() == Some(b"h2") {
                            return h2_serve(&s, 0, &seen, &|c, ev| {
                                if let Some(Event::Request { stream, end_stream: true, .. }) = ev {
                                    c.answer(*stream, b"well");
                                }
                            })
                            .await;
                        }
                        let mut buf = Some(rt::buf_pool().get());
                        while let Ok(n) = uniproxy_http::io::read_head(&s, &mut buf, 16_384, Duration::from_secs(5)).await {
                            buf.as_mut().unwrap().advance(n);
                            let _ = s.send_all(uniproxy_buf::Buf::from_vec(ok("well"))).await;
                        }
                    });
                }
            });
            let more = format!("    backend_tls: {{ ca: \"{}\", sni: backend.internal }}\n", dir.join("ca.pem").display());
            let server = checked(&format!("https://{addr}"), &format!("path: /up, alpn: \"{offers}\""), &more);
            until(offers, || server.is_up() && agreed.borrow().len() >= 3).await;
            assert!(server.is_up());
            assert!(agreed.borrow().iter().all(|a| a == chosen.as_bytes()), "{offers}: {:?}", agreed.borrow());
            assert_eq!(!seen.borrow().is_empty(), chosen == "h2");
        });
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// `set-var` before the connection, and the port from it; what is no port leaves that of the server.
#[test]
fn the_port_of_a_check_comes_from_its_variables() {
    rt::block_on(async {
        let (own, other) = (backend(|_| ok("own")), backend(|_| ok("other")));
        let of = |value: String| format!("path: /up, port_expr: \"var(check.port)\", vars: [{{set_var: {{name: check.port, expr: \"{value}\"}}}}]");
        let server = checked(&own.addr.to_string(), &of(format!("int({})", other.addr.port())), "");
        until("the other port", || answered(2)(&other)).await;
        assert!(server.is_up() && own.seen.borrow().is_empty());
        for no_port in ["int(0)", "int(70000)", "str(none)"] {
            own.seen.borrow_mut().clear();
            let server = checked(&own.addr.to_string(), &of(no_port.into()), "");
            until(no_port, || answered(2)(&own)).await;
            assert!(server.is_up(), "{no_port}");
        }
    });
}
