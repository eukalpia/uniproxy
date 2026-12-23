//! WebSocket over HTTP/2 (RFC 8441): the client opens a stream for it, the server gets the
//! handshake of HTTP/1.1.

use crate::support;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::mpsc;
use std::time::Duration;

use base64::Engine as _;
use support::h2c::Client;
use support::*;
use uniproxy_h2::ErrorCode;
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

/// Requests go to this server over HTTP/2, a WebSocket over HTTP/1.1: TLS must agree on that.
#[test]
fn a_tls_server_is_not_offered_http2_for_it() {
    use uniproxy_tls::{CertStore, TlsStream, server_config};
    let ck = rcgen::generate_simple_self_signed(vec!["ws.internal".to_string()]).unwrap();
    let mut store = CertStore::new();
    store.add_pem(ck.cert.pem().as_bytes(), ck.signing_key.serialize_pem().as_bytes()).unwrap();
    let ca = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("ws-ca-{}.pem", std::process::id()));
    std::fs::write(&ca, ck.cert.pem()).unwrap();
    let tls = server_config(std::sync::Arc::new(store), &[b"h2", b"http/1.1"]).unwrap();
    let ca_path = ca.display().to_string();
    let answer = rt::block_on(async move {
        let l = rt::TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = l.local_addr().unwrap();
        rt::spawn(async move {
            let (tcp, _) = l.accept().await.unwrap();
            let s = TlsStream::accept(tcp, tls, Duration::from_secs(5)).await.unwrap();
            assert_eq!(s.alpn(), Some(&b"http/1.1"[..]));
            let mut buf = Some(rt::buf_pool().get());
            uniproxy_http::io::read_head(&s, &mut buf, 16_384, Duration::from_secs(5)).await.unwrap();
            let head = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
            let _ = s.send_all(uniproxy_buf::Buf::from_vec(head.to_vec())).await;
        });
        let p = proxy(&format!("sites:\n  a.test:\n    to: \"h2://{addr}\"\n    backend_tls: {{ ca: \"{ca_path}\", sni: ws.internal }}\n"), opts());
        client(move || {
            let mut s = connect(p);
            s.write_all(b"GET /ws HTTP/1.1\r\nHost: a.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n").unwrap();
            read_resp(&mut s, &mut Vec::new(), true).unwrap()
        })
        .await
    });
    std::fs::remove_file(&ca).unwrap();
    assert_eq!(answer.status, 101);
}
