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
    let opt = |p: Option<&str>| p.map(|p| format!(", proto: {p}")).unwrap_or_default();
    proxy_with(tag, &opt(http_proto), &opt(https_proto))
}

/// With these keys of the listeners.
fn proxy_with(tag: &str, http_keys: &str, https_keys: &str) -> Ports {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("proto-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let ck = rcgen::generate_simple_self_signed(vec!["m.test".to_string()]).unwrap();
    let (cert, key) = (dir.join("m.pem"), dir.join("m.key"));
    std::fs::write(&cert, ck.cert.pem()).unwrap();
    std::fs::write(&key, ck.signing_key.serialize_pem()).unwrap();
    let (http, https) = (free_port(), free_port());
    let text = format!(
        "listen:\n  http: {{address: \"127.0.0.1:{http}\"{http_keys}}}\n  https: {{address: \"127.0.0.1:{https}\"{https_keys}}}\n\
         sites:\n  m.test:\n    to: [\"127.0.0.1:{}\"]\n    http: serve\n    tls: {{cert: \"{}\", key: \"{}\"}}\n",
        backend(),
        cert.display(),
        key.display(),
    );
    let proc_ = start(&write_config(&format!("proto-{tag}"), &text));
    Ports { http, https, _proc: proc_ }
}

/// The ALPN protocol that the proxy picks for `offer`, or `None` when the handshake fails.
fn alpn_of(port: u16, offer: &[&[u8]]) -> Option<String> {
    alpn_with(port, client_config(RootsChoice::DangerousInsecureSkipVerifyForTestBackends, offer).unwrap())
}

/// The same with this configuration, which gets a session.
fn alpn_with(port: u16, cfg: Arc<rustls::ClientConfig>) -> Option<String> {
    let started = Instant::now();
    let mut sock = loop {
        match TcpStream::connect(("127.0.0.1", port)) {
            Ok(s) => break s,
            Err(_) if started.elapsed() < Duration::from_secs(15) => std::thread::sleep(Duration::from_millis(20)),
            Err(_) => return None,
        }
    };
    sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut conn = rustls::ClientConnection::new(cfg, ServerName::try_from("m.test").unwrap()).unwrap();
    conn.complete_io(&mut sock).ok()?;
    // (The sessions come after the handshake.)
    let mut tls = rustls::Stream::new(&mut conn, &mut sock);
    if tls.conn.alpn_protocol() == Some(b"http/1.1") {
        let _ = tls.write_all(GET).and_then(|()| tls.read(&mut [0; 1]));
    }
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

/// The first of the listener's list that the client has. `curl -0` names only `http/1.0`, and is served.
#[test]
fn the_order_of_alpn_is_that_of_the_listener() {
    let both: &[&[u8]] = &[b"h2", b"http/1.1"];
    let p = proxy_with("alpn-order", "", ", alpn: [http/1.1, h2]");
    assert_eq!(alpn_of(p.https, both).as_deref(), Some("http/1.1"));
    assert_eq!(alpn_of(p.https, &[b"h2"]).as_deref(), Some("h2"));
    assert_eq!(alpn_of(p.https, &[b"http/1.0"]).as_deref(), Some("http/1.0"));
    assert_eq!(alpn_of(p.https, &[b"imap"]), None, "a client of another protocol is refused (RFC 7301)");
}

/// `no-alpn`: whoever offers something agrees on nothing, and HTTP/1.1 is spoken.
#[test]
fn a_listener_without_alpn_speaks_http_1_with_everybody() {
    let p = proxy_with("alpn-off", "", ", alpn: off");
    let mut cfg = client_config(RootsChoice::DangerousInsecureSkipVerifyForTestBackends, &[b"h2"]).unwrap();
    let mut conn = rustls::ClientConnection::new(Arc::new(Arc::make_mut(&mut cfg).clone()), ServerName::try_from("m.test").unwrap()).unwrap();
    let started = Instant::now();
    let mut sock = loop {
        match TcpStream::connect(("127.0.0.1", p.https)) {
            Ok(s) => break s,
            Err(e) => assert!(started.elapsed() < Duration::from_secs(15), "{e}"),
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut tls = rustls::Stream::new(&mut conn, &mut sock);
    tls.write_all(GET).unwrap();
    let mut answer = String::new();
    let _ = tls.read_to_string(&mut answer);
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    assert_eq!(conn.alpn_protocol(), None);
}

/// `early_data` of a listener reaches its handshakes: a client that comes back is answered with its first message.
#[test]
fn a_client_that_comes_back_may_be_early_where_the_listener_says_so() {
    let p = proxy_with("early", "", ", early_data: true");
    let q = proxy_with("not-early", "", "");
    for (port, takes) in [(p.https, true), (q.https, false)] {
        let mut cfg = client_config(RootsChoice::DangerousInsecureSkipVerifyForTestBackends, &[b"http/1.1"]).unwrap();
        Arc::make_mut(&mut cfg).enable_early_data = true;
        assert!(alpn_with(port, cfg.clone()).is_some());
        let mut conn = rustls::ClientConnection::new(cfg, ServerName::try_from("m.test").unwrap()).unwrap();
        let mut sock = TcpStream::connect(("127.0.0.1", port)).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        assert_eq!(conn.early_data().map(|mut early| early.write_all(GET).unwrap()).is_some(), takes);
        let mut answer = String::new();
        let mut tls = rustls::Stream::new(&mut conn, &mut sock);
        if !takes {
            tls.write_all(GET).unwrap();
        }
        let _ = tls.read_to_string(&mut answer);
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        assert_eq!(conn.is_early_data_accepted(), takes);
    }
}
