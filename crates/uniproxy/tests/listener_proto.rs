//! `proto h1` and `proto h2` of a listener, over real sockets. `h1`: the HTTP/2 preface is refused
//! with 400, and TLS offers only `http/1.1`. `h2`: an HTTP/1.1 request is refused with 400, and TLS
//! offers only `h2`. Without the key both protocols are as before.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use uniproxy_tls::{RootsChoice, client_config};

use crate::support::{free_port, start, write_config};

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: m.test\r\nConnection: close\r\n\r\n";

/// A backend that answers 200 to every request.
fn backend() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            std::thread::spawn(move || {
                let mut s = s;
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf);
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
            });
        }
    });
    port
}

/// Connects, retrying while the proxy starts; the first answer bytes (one read), `None` on a
/// refused handshake or no answer within the time.
fn raw(port: u16, send: &[u8]) -> Option<Vec<u8>> {
    let started = Instant::now();
    let mut sock = loop {
        match TcpStream::connect(("127.0.0.1", port)) {
            Ok(s) => break s,
            Err(_) if started.elapsed() < Duration::from_secs(15) => std::thread::sleep(Duration::from_millis(20)),
            Err(_) => return None,
        }
    };
    sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    sock.write_all(send).ok()?;
    let mut buf = vec![0u8; 4096];
    let n = sock.read(&mut buf).ok()?;
    (n > 0).then(|| buf[..n].to_vec())
}

fn starts(answer: &Option<Vec<u8>>, prefix: &str) -> bool {
    answer.as_deref().is_some_and(|a| a.starts_with(prefix.as_bytes()))
}

struct Ports {
    http: u16,
    https: u16,
    _proc: crate::support::Proc,
}

fn proxy(tag: &str, http_proto: Option<&str>, https_proto: Option<&str>) -> Ports {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("proto-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let ck = rcgen::generate_simple_self_signed(vec!["m.test".to_string()]).unwrap();
    let (cert, key) = (dir.join("m.pem"), dir.join("m.key"));
    std::fs::write(&cert, ck.cert.pem()).unwrap();
    std::fs::write(&key, ck.signing_key.serialize_pem()).unwrap();
    let (http, https) = (free_port(), free_port());
    let opt = |p: Option<&str>| p.map(|p| format!(", proto: {p}")).unwrap_or_default();
    let text = format!(
        "listen:\n  http: {{address: \"127.0.0.1:{http}\"{}}}\n  https: {{address: \"127.0.0.1:{https}\"{}}}\n\
         sites:\n  m.test:\n    to: [\"127.0.0.1:{}\"]\n    http: serve\n    tls: {{cert: \"{}\", key: \"{}\"}}\n",
        opt(http_proto),
        opt(https_proto),
        backend(),
        cert.display(),
        key.display(),
    );
    let proc_ = start(&write_config(&format!("proto-{tag}"), &text));
    Ports { http, https, _proc: proc_ }
}

/// The ALPN protocol that the proxy picks for `offer`, or `None` when the handshake fails.
fn alpn_of(port: u16, offer: &[&[u8]]) -> Option<String> {
    let mut cfg = client_config(RootsChoice::DangerousInsecureSkipVerifyForTestBackends, offer).unwrap();
    let cfg = Arc::make_mut(&mut cfg).clone();
    let started = Instant::now();
    let mut sock = loop {
        match TcpStream::connect(("127.0.0.1", port)) {
            Ok(s) => break s,
            Err(_) if started.elapsed() < Duration::from_secs(15) => std::thread::sleep(Duration::from_millis(20)),
            Err(_) => return None,
        }
    };
    sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut conn = rustls::ClientConnection::new(Arc::new(cfg), ServerName::try_from("m.test").unwrap()).unwrap();
    conn.complete_io(&mut sock).ok()?;
    conn.alpn_protocol().map(|p| String::from_utf8_lossy(p).into_owned())
}

#[test]
fn proto_h1_refuses_the_preface_and_serves_http_1() {
    let p = proxy("h1", Some("h1"), Some("h1"));
    assert!(starts(&raw(p.http, PREFACE), "HTTP/1.1 400"), "the preface in the clear gets 400");
    assert!(starts(&raw(p.http, GET), "HTTP/1.1 200"), "HTTP/1.1 is served");
}

#[test]
fn proto_h2_refuses_http_1_and_serves_the_preface() {
    let p = proxy("h2", Some("h2"), Some("h2"));
    assert!(starts(&raw(p.http, GET), "HTTP/1.1 400"), "an HTTP/1.1 request gets 400");
    let answer = raw(p.http, PREFACE);
    assert!(answer.is_some() && !starts(&answer, "HTTP/1.1"), "the preface is HTTP/2: {answer:?}");
}

#[test]
fn without_the_key_both_protocols_are_served_as_before() {
    let p = proxy("none", None, None);
    assert!(starts(&raw(p.http, GET), "HTTP/1.1 200"));
    assert!(!starts(&raw(p.http, PREFACE), "HTTP/1.1"), "the preface is HTTP/2");
    assert_eq!(alpn_of(p.https, &[b"h2", b"http/1.1"]).as_deref(), Some("h2"));
}

#[test]
fn proto_h1_offers_http_1_only_in_alpn() {
    let p = proxy("tls-h1", None, Some("h1"));
    assert_eq!(alpn_of(p.https, &[b"h2", b"http/1.1"]).as_deref(), Some("http/1.1"));
}

#[test]
fn proto_h2_offers_h2_only_in_alpn() {
    let p = proxy("tls-h2", None, Some("h2"));
    assert_eq!(alpn_of(p.https, &[b"h2", b"http/1.1"]).as_deref(), Some("h2"));
    assert_eq!(alpn_of(p.https, &[b"http/1.1"]), None, "a client that offers only http/1.1 is refused");
}
