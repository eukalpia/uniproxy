//! WebSocket over HTTP/2 (RFC 8441): to clients and to servers, each side on its own.

use crate::support;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::mpsc;
use std::time::Duration;

use base64::Engine as _;
use support::h2c::Client;
use support::h2s::{H2Backend, h2_backend_with, h2_serve};
use support::*;
use uniproxy_h2::ErrorCode;
use uniproxy_h2conn::{Event, Settings};
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

const PROTOCOL: (&str, &str) = (":protocol", "websocket");

fn accept_of(key: &str) -> String {
    let text = format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    base64::engine::general_purpose::STANDARD.encode(ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, text.as_bytes()))
}

fn head_of(s: &mut impl Read) -> Seen {
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        s.read_exact(&mut b).unwrap();
        head.push(b[0]);
    }
    Seen { head: String::from_utf8(head).unwrap(), body: Vec::new() }
}

/// A server that takes connections one by one and leaves each to `serve`.
fn server(serve: impl Fn(TcpStream, Seen) + Send + 'static) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            let head = head_of(&mut s);
            serve(s, head);
        }
    });
    addr
}

fn switch(s: &mut TcpStream, accept: &str, then: &[u8]) {
    let head = format!("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\nSec-WebSocket-Protocol: chat\r\n\r\n");
    s.write_all(&[head.as_bytes(), then].concat()).unwrap();
}

fn echo(mut s: TcpStream, head: Seen) {
    switch(&mut s, &accept_of(&head.header("sec-websocket-key").unwrap()), b"hello");
    let mut b = vec![0u8; 65536];
    loop {
        match s.read(&mut b) {
            Ok(n) if n > 0 => s.write_all(&b[..n]).unwrap(),
            _ => return,
        }
    }
}

fn opts() -> HttpOptions {
    HttpOptions::default()
}

#[test]
fn a_stream_of_http2_is_a_websocket() {
    let (heads, seen) = mpsc::channel();
    let ws = server(move |s, head| {
        heads.send(head.clone()).unwrap();
        echo(s, head);
    });
    let (answer, other) = rt::block_on(async move {
        let p = proxy(&format!("sites:\n{}", site("a.test", ws)), opts());
        client(move || {
            let mut c = Client::connect(p);
            let extra = [PROTOCOL, ("sec-websocket-version", "13"), ("sec-websocket-key", "bm90IGZvciB0aGUgc2VydmVy"), ("sec-websocket-protocol", "chat")];
            let id = c.head("CONNECT", "a.test", "/ws?a=1", &extra, false);
            // The client need not wait for the answer.
            let sent: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
            c.data(id, &sent, false);
            assert_eq!(c.read_part(id, 5 + sent.len()), [b"hello", &sent[..]].concat());
            c.data(id, b"last", true);
            let answer = c.read(id);
            assert!(answer.body.ends_with(b"last"));
            // The connection goes on.
            let other = c.head("CONNECT", "a.test", "/again", &[PROTOCOL], false);
            c.data(other, b"x", true);
            (answer, c.read(other))
        })
        .await
    });
    assert_eq!((answer.status, answer.reset), (200, None));
    assert_eq!((other.body.as_slice(), other.reset), (&b"hellox"[..], None));
    assert_eq!(answer.header("sec-websocket-protocol"), Some("chat"));
    for gone in ["sec-websocket-accept", "upgrade", "connection", "content-length"] {
        assert_eq!(answer.header(gone), None, "{gone}");
    }
    let head = seen.recv().unwrap();
    assert!(head.head.starts_with("GET /ws?a=1 HTTP/1.1\r\n"), "{}", head.head);
    assert_eq!(head.header("host").as_deref(), Some("a.test"));
    assert_eq!(head.header("upgrade").as_deref(), Some("websocket"));
    assert_eq!(head.header("connection").map(|v| v.to_ascii_lowercase()).as_deref(), Some("upgrade"));
    assert_eq!(head.header("sec-websocket-version").as_deref(), Some("13"));
    let keys: Vec<&str> = head.head.lines().filter(|l| l.to_ascii_lowercase().starts_with("sec-websocket-key:")).collect();
    assert!(keys.len() == 1 && !keys[0].contains("bm90IGZvciB0aGUgc2VydmVy"), "{keys:?}");
}

/// For the client a 2xx opens the tunnel, so only a server that has switched may cause one.
#[test]
fn only_a_server_that_switches_opens_the_tunnel() {
    let ws = server(|mut s, head| match head.head.split(' ').nth(1).unwrap() {
        "/page" => s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npage").unwrap(),
        "/forbidden" => s.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 2\r\n\r\nno").unwrap(),
        "/cached" => switch(&mut s, &accept_of("bm90IGZvciB0aGUgc2VydmVy"), b""),
        "/silent" => s.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n").unwrap(),
        other => panic!("{other}"),
    });
    rt::block_on(async move {
        let p = proxy(&format!("sites:\n{}", site("a.test", ws)), opts());
        client(move || {
            let mut c = Client::connect(p);
            for (path, status, body) in [("/page", 502, None), ("/cached", 502, None), ("/silent", 502, None), ("/forbidden", 403, Some(&b"no"[..]))] {
                let id = c.head("CONNECT", "a.test", path, &[PROTOCOL], false);
                let answer = c.read(id);
                assert_eq!(answer.status, status, "{path}");
                assert!(body.is_none_or(|b| b == answer.body), "{path}: {answer:?}");
            }
        })
        .await;
    });
}

#[test]
fn what_no_server_gets_to_see_is_refused() {
    let ws = server(|_, head| panic!("{}", head.head));
    rt::block_on(async move {
        let rules = "    http_request:\n      - return status 200 content-type text/plain string hi if { path /own }\n";
        let p = proxy(&format!("sites:\n{}{rules}", site("a.test", ws)), opts());
        client(move || {
            let mut c = Client::connect(p);
            // HTTP/2 inside of a tunnel is what no rule looks into.
            let h2c = c.head("CONNECT", "a.test", "/", &[(":protocol", "h2c")], false);
            assert_eq!(c.read(h2c).status, 501);
            let plain = c.send("GET", "a.test", "/own", &[], None);
            assert_eq!(c.read(plain).status, 200);
            let own = c.head("CONNECT", "a.test", "/own", &[PROTOCOL], false);
            let answer = c.read(own);
            assert_eq!((answer.status, answer.reset), (0, Some(ErrorCode::INTERNAL_ERROR)));
        })
        .await;
    });
}

#[test]
fn a_tunnel_that_is_cut_is_a_reset_on_the_other_side() {
    let (gone, closed) = mpsc::channel();
    let ws = server(move |mut s, head| {
        switch(&mut s, &accept_of(&head.header("sec-websocket-key").unwrap()), b"");
        let mut b = [0u8; 5];
        s.read_exact(&mut b).unwrap();
        gone.send(s.read(&mut b).map_or(true, |n| n == 0)).unwrap();
    });
    let lines = log_lines("%ST %U %B", &format!("    to: [\"{ws}\"]\n"), 1, move |p| {
        let mut c = Client::connect(p);
        let id = c.head("CONNECT", "a.test", "/", &[PROTOCOL], false);
        c.data(id, b"12345", false);
        assert_eq!(c.status(id), 200);
        std::thread::sleep(Duration::from_millis(50));
        c.reset(id);
        assert!(closed.recv_timeout(Duration::from_secs(5)).unwrap(), "the server is told");
    });
    let mut words = lines[0].split(' ');
    assert_eq!(words.next(), Some("101"));
    // The bytes count although the client has cut the stream.
    assert!(words.next().unwrap().parse::<u64>().unwrap() > 5, "{lines:?}");
}

#[test]
fn it_can_be_switched_off() {
    let ws = server(|_, head| panic!("{}", head.head));
    rt::block_on(async move {
        let p = proxy(&format!("limits: {{ http2: {{ websocket: false }} }}\nsites:\n{}", site("a.test", ws)), opts());
        client(move || {
            let mut c = Client::connect(p);
            let id = c.head("CONNECT", "a.test", "/", &[PROTOCOL], false);
            assert_eq!(c.read(id).reset, Some(ErrorCode::PROTOCOL_ERROR));
        })
        .await;
    });
}

/// A server that has HTTP/2 but no WebSocket over it. With `h1` it is not even asked: TLS agrees
/// on HTTP/1.1 at once.
#[test]
fn over_tls_the_protocol_is_agreed_on() {
    use uniproxy_tls::{CertStore, TlsStream, server_config};
    let ck = rcgen::generate_simple_self_signed(vec!["ws.internal".to_string()]).unwrap();
    let mut store = CertStore::new();
    store.add_pem(ck.cert.pem().as_bytes(), ck.signing_key.serialize_pem().as_bytes()).unwrap();
    let ca = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("ws-ca-{}.pem", std::process::id()));
    std::fs::write(&ca, ck.cert.pem()).unwrap();
    let tls = server_config(std::sync::Arc::new(store), &[b"h2", b"http/1.1"]).unwrap();
    let ca_path = ca.display().to_string();
    for (websocket, expected) in [("auto", &["h2", "http/1.1"][..]), ("h1", &["http/1.1"])] {
        let (chosen, protocols) = mpsc::channel();
        let (tls, ca_path) = (tls.clone(), ca_path.clone());
        let status = rt::block_on(async move {
            let l = rt::TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
            let addr = l.local_addr().unwrap();
            rt::spawn(async move {
                loop {
                    let (tcp, _) = l.accept().await.unwrap();
                    let s = TlsStream::accept(tcp, tls.clone(), Duration::from_secs(5)).await.unwrap();
                    chosen.send(String::from_utf8(s.alpn().unwrap().to_vec()).unwrap()).unwrap();
                    if s.alpn() == Some(b"h2") {
                        rt::spawn(async move { h2_serve(&s, 0, &Default::default(), &|_, ev| assert!(ev.is_none(), "{ev:?}")).await });
                        continue;
                    }
                    let mut buf = Some(rt::buf_pool().get());
                    uniproxy_http::io::read_head(&s, &mut buf, 16_384, Duration::from_secs(5)).await.unwrap();
                    let head = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
                    let _ = s.send_all(uniproxy_buf::Buf::from_vec(head.to_vec())).await;
                }
            });
            let to = format!("    to:\n      - {{ addr: \"h2://{addr}\", websocket: {websocket} }}\n    health: off\n");
            let p = proxy(&format!("sites:\n  a.test:\n{to}    backend_tls: {{ ca: \"{ca_path}\", sni: ws.internal }}\n"), opts());
            client(move || {
                let mut s = connect(p);
                s.write_all(b"GET /ws HTTP/1.1\r\nHost: a.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n").unwrap();
                read_resp(&mut s, &mut Vec::new(), true).unwrap().status
            })
            .await
        });
        assert_eq!((status, protocols.try_iter().collect::<Vec<_>>()), (101, expected.iter().map(|p| p.to_string()).collect()), "{websocket}");
    }
    std::fs::remove_file(&ca).unwrap();
}

/// A server of HTTP/2 that takes a WebSocket as a stream: it says hello, then sends back what
/// comes. It cuts the stream when it gets `cut`.
fn echo_h2() -> H2Backend {
    h2_backend_with(Settings { connect_protocol: true, ..Settings::default() }, |c, ev| match ev {
        Some(Event::Request { stream, headers, .. }) if headers.iter().any(|(n, v)| n == b":path" && v == b"/forbidden") => {
            c.head(*stream, &[(":status", "403")], false);
            c.body(*stream, b"no", Some(&[]));
        }
        Some(Event::Request { stream, .. }) => {
            c.head(*stream, &[(":status", "200"), ("sec-websocket-protocol", "chat"), ("sec-websocket-accept", "theirs")], false);
            c.body(*stream, b"hello", None);
        }
        Some(Event::Data { stream, data, .. }) if data == b"cut" => c.h2.send_reset(*stream, ErrorCode::INTERNAL_ERROR).unwrap(),
        Some(Event::Data { stream, data, end_stream }) => c.body(*stream, data, end_stream.then_some(&[][..])),
        _ => {}
    })
}

const KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";

/// Asks for a WebSocket over HTTP/1.1.
fn ask(p: SocketAddr, path: &str) -> (TcpStream, Seen) {
    let mut s = connect(p);
    let head = format!("GET {path} HTTP/1.1\r\nHost: a.test\r\nUpgrade: WebSocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {KEY}\r\n\r\n");
    s.write_all(head.as_bytes()).unwrap();
    let answer = head_of(&mut s);
    (s, answer)
}

#[test]
fn a_server_of_http2_gets_a_stream() {
    rt::block_on(async {
        let b = echo_h2();
        let p = proxy(&format!("sites:\n  a.test:\n    to: \"h2c://{}\"\n", b.addr), opts());
        let answer = client(move || {
            let (mut s, answer) = ask(p, "/ws?a=1");
            let sent: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
            let (mut up, all) = (s.try_clone().unwrap(), sent.clone());
            let writer = std::thread::spawn(move || {
                up.write_all(&all).unwrap();
                up.shutdown(std::net::Shutdown::Write).unwrap();
            });
            let mut got = Vec::new();
            s.read_to_end(&mut got).unwrap();
            writer.join().unwrap();
            assert!(got == [b"hello", &sent[..]].concat(), "{} bytes", got.len());
            // From HTTP/2 to HTTP/2.
            let mut c = Client::connect(p);
            let id = c.head("CONNECT", "a.test", "/ws", &[PROTOCOL], false);
            c.data(id, b"!", true);
            let both = c.read(id);
            assert_eq!((both.status, both.reset, &both.body[..]), (200, None, &b"hello!"[..]));
            answer
        })
        .await;
        assert!(answer.head.starts_with("HTTP/1.1 101 "), "{}", answer.head);
        assert_eq!(answer.header("sec-websocket-accept"), Some(accept_of(KEY)));
        assert_eq!(answer.header("sec-websocket-protocol").as_deref(), Some("chat"));
        assert_eq!(answer.header("upgrade").as_deref(), Some("websocket"));
        assert_eq!((b.connections.get(), b.seen.borrow().len()), (1, 2));
        let seen = &b.seen.borrow()[0];
        let expected = [(":method", "CONNECT"), (":protocol", "websocket"), (":scheme", "http"), (":authority", "a.test"), (":path", "/ws?a=1"), ("sec-websocket-version", "13")];
        for (name, value) in expected {
            assert_eq!(seen.header(name), Some(value), "{name}");
        }
        for name in ["sec-websocket-key", "upgrade", "connection", "te", "content-length"] {
            assert_eq!(seen.header(name), None, "{name}");
        }
    });
}

#[test]
fn a_server_of_http2_may_refuse_or_cut_it() {
    rt::block_on(async {
        let b = echo_h2();
        let p = proxy(&format!("sites:\n  a.test:\n    to: \"h2c://{}\"\n", b.addr), opts());
        client(move || {
            let (_, refused) = ask(p, "/forbidden");
            assert!(refused.head.starts_with("HTTP/1.1 403 "), "{}", refused.head);
            let (mut s, answer) = ask(p, "/");
            assert!(answer.head.starts_with("HTTP/1.1 101 "), "{}", answer.head);
            s.write_all(b"cut").unwrap();
            let mut got = Vec::new();
            let _ = s.read_to_end(&mut got); // an end or an error, but not silence
            assert_eq!(got, b"hello");
        })
        .await;
    });
}

/// Most servers of HTTP/2 take a WebSocket over HTTP/1.1 only.
#[test]
fn a_server_of_http2_that_does_not_take_it_gets_http1() {
    rt::block_on(async {
        let l = rt::TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = l.local_addr().unwrap();
        rt::spawn(async move {
            let (asked, _) = l.accept().await.unwrap();
            rt::spawn(async move { h2_serve(&asked, 0, &Default::default(), &|_, ev| assert!(ev.is_none(), "{ev:?}")).await });
            loop {
                let (s, _) = l.accept().await.unwrap();
                let mut buf = Some(rt::buf_pool().get());
                uniproxy_http::io::read_head(&s, &mut buf, 16_384, Duration::from_secs(5)).await.unwrap();
                assert!(buf.unwrap().as_slice().starts_with(b"GET /ws HTTP/1.1\r\n"));
                let head = format!("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n", accept_of(KEY));
                let _ = s.send_all(uniproxy_buf::Buf::from_vec(head.into_bytes())).await;
            }
        });
        let p = proxy(&format!("sites:\n  a.test:\n    to: \"h2c://{addr}\"\n    health: off\n"), opts());
        client(move || {
            for _ in 0..3 {
                let (_, answer) = ask(p, "/ws");
                assert!(answer.head.starts_with("HTTP/1.1 101 "), "{}", answer.head);
            }
        })
        .await;
    });
}

#[test]
fn the_configuration_can_keep_it_to_http1() {
    let ws = server(echo);
    rt::block_on(async move {
        let p = proxy(&format!("sites:\n  a.test:\n    to:\n      - {{ addr: \"h2c://{ws}\", websocket: h1 }}\n    health: off\n"), opts());
        client(move || {
            let (_, answer) = ask(p, "/ws");
            assert!(answer.head.starts_with("HTTP/1.1 101 "), "{}", answer.head);
        })
        .await;
    });
}
