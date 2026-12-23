//! Health checks over TLS (`health.tls`, HAProxy `check-ssl`): they verify exactly as the traffic
//! does, with the route's `backend_tls`, and they show the server the name, the ALPN and the client
//! certificate that the route configures.

use crate::support;

use std::cell::RefCell;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use support::*;
use uniproxy_buf::Buf;
use uniproxy_rt::{self as rt, TcpListener};
use uniproxy_tls::{CertStore, TlsStream, server_config, server_config_client_auth};

/// What a TLS check (or request) made the backend see.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Seen {
    sni: Option<String>,
    alpn: Option<Vec<u8>>,
    client_cert: bool,
}

/// A TLS backend for `localhost`, answering `200` to every request; with `require_client` it asks
/// for a client certificate from the CA it was given.
struct TlsBackend {
    addr: SocketAddr,
    ca_pem: String,
    client_cert_pem: String,
    client_key_pem: String,
    seen: Rc<RefCell<Vec<Seen>>>,
}

fn tls_backend(require_client: bool) -> TlsBackend {
    tls_backend_with(require_client, &[b"http/1.1"])
}

fn tls_backend_with(require_client: bool, alpn: &[&[u8]]) -> TlsBackend {
    let server = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let mut store = CertStore::new();
    store.add_pem(server.cert.pem().as_bytes(), server.signing_key.serialize_pem().as_bytes()).unwrap();
    let store = Arc::new(store);

    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params.distinguished_name.push(rcgen::DnType::CommonName, "Test Client CA");
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let issuer = rcgen::Issuer::new(ca_params, &ca_key);
    let client_key = rcgen::KeyPair::generate().unwrap();
    let mut cp = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    cp.distinguished_name.push(rcgen::DnType::CommonName, "checker");
    let client_cert = cp.signed_by(&client_key, &issuer).unwrap();

    let config = if require_client {
        // The server asks for client certificates from the client CA.
        server_config_client_auth(store, alpn, ca_cert.pem().as_bytes(), true, uniproxy_tls::TLS_1_2_AND_UP).unwrap()
    } else {
        server_config(store, alpn).unwrap()
    };
    let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = l.local_addr().unwrap();
    let seen = Rc::new(RefCell::new(Vec::new()));
    let log = seen.clone();
    rt::spawn(async move {
        loop {
            let Ok((tcp, _)) = l.accept().await else { return };
            let (config, log) = (config.clone(), log.clone());
            rt::spawn(async move {
                let Ok(s) = TlsStream::accept(tcp, config, Duration::from_secs(5)).await else { return };
                log.borrow_mut().push(Seen {
                    sni: s.sni().map(str::to_string),
                    alpn: s.alpn().map(<[u8]>::to_vec),
                    client_cert: s.peer_cert_der().is_some(),
                });
                let mut buf = rt::buf_pool().get();
                let mut acc = Vec::new();
                loop {
                    let (r, b) = s.recv(buf).await;
                    buf = b;
                    match r {
                        Ok(n) if n > 0 => {
                            acc.extend_from_slice(buf.as_slice());
                            buf.clear();
                        }
                        _ => return,
                    }
                    while let Some(i) = acc.windows(4).position(|w| w == b"\r\n\r\n") {
                        acc.drain(..i + 4);
                        let resp = "HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";
                        if s.send_all(Buf::from_vec(resp.as_bytes().to_vec())).await.0.is_err() {
                            return;
                        }
                    }
                }
            });
        }
    });
    TlsBackend {
        addr,
        // The route trusts the server's own (self-signed) certificate, as in backend_tls.ca.
        ca_pem: server.cert.pem(),
        client_cert_pem: client_cert.pem(),
        client_key_pem: client_key.serialize_pem(),
        seen,
    }
}

/// A file for a `backend_tls` path, removed when dropped.
struct TempFile(PathBuf);

impl TempFile {
    fn new(tag: &str, pem: &str) -> TempFile {
        // Unique per file: tests of one process run in parallel and must not share a name.
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("uniproxy-health-tls-{}-{n}-{tag}.pem", std::process::id()));
        std::fs::write(&p, pem).unwrap();
        TempFile(p)
    }
    fn path(&self) -> String {
        self.0.display().to_string()
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// A site whose traffic goes to a plain backend (answers `plain`), and whose check goes to the TLS
/// backend on its port. The route's `backend_tls` trusts the server's certificate, names `sni`,
/// and presents the client certificate when `client` is given.
fn site(tls: &TlsBackend, sni: &str, ca: &TempFile, client: Option<(&TempFile, &TempFile)>, health_tls: &str) -> String {
    let plain = backend(|_| ok("plain"));
    let cert = match client {
        Some((c, k)) => format!(", cert: \"{}\", key: \"{}\"", c.path(), k.path()),
        None => String::new(),
    };
    format!(
        "sites:\n  a.test:\n    to: [\"{}\"]\n    health: {{port: {}, path: /up, every: 50ms, fall: 1, rise: 1{health_tls}}}\n    backend_tls: {{ca: \"{}\", sni: {sni}{cert}}}\n",
        plain.addr,
        tls.addr.port(),
        ca.path()
    )
}

#[test]
fn a_tls_check_verifies_the_server_and_shows_it_the_route_name_and_alpn() {
    rt::block_on(async {
        let tls = tls_backend(false);
        let ca = TempFile::new("ca", &tls.ca_pem);
        let p = proxy_with_checks(&site(&tls, "localhost", &ca, None, ", tls: true"));
        let up = client(move || until_status(p, "a.test", 200)).await;
        let seen = tls.seen.borrow().clone();
        assert!(up, "a check over TLS with the right CA and name must pass");
        assert!(!seen.is_empty() && seen.iter().all(|s| s.sni.as_deref() == Some("localhost")), "{seen:?}");
        assert!(seen.iter().all(|s| s.alpn.as_deref() == Some(b"http/1.1".as_slice())), "{seen:?}");
    });
}

/// The server prefers HTTP/2, and the traffic speaks it: a check that does not must not offer it.
#[test]
fn an_http1_check_of_an_http2_server_agrees_on_http1() {
    rt::block_on(async {
        let tls = tls_backend_with(false, &[b"h2", b"http/1.1"]);
        let ca = TempFile::new("ca", &tls.ca_pem);
        let _p = proxy_with_checks(&format!(
            "sites:\n  a.test:\n    to: [\"h2://{}\"]\n    health: {{path: /up, every: 20ms}}\n    backend_tls: {{ca: \"{}\", sni: localhost}}\n",
            tls.addr,
            ca.path()
        ));
        let t = std::time::Instant::now();
        while tls.seen.borrow().len() < 3 && t.elapsed() < Duration::from_secs(5) {
            rt::sleep(Duration::from_millis(5)).await;
        }
        let seen = tls.seen.borrow().clone();
        assert!(seen.len() >= 3 && seen.iter().all(|s| s.alpn.as_deref() == Some(b"http/1.1")), "{seen:?}");
    });
}

#[test]
fn a_tls_check_with_a_wrong_name_fails_and_never_completes_a_handshake() {
    rt::block_on(async {
        let tls = tls_backend(false);
        let ca = TempFile::new("ca", &tls.ca_pem);
        let p = proxy_with_checks(&site(&tls, "wrong.test", &ca, None, ", tls: true"));
        let down = client(move || until_status(p, "a.test", 503)).await;
        let seen = tls.seen.borrow().clone();
        assert!(down, "a certificate for another name must not pass the check");
        assert!(seen.is_empty(), "the handshake must fail before the server sees a request: {seen:?}");
    });
}

#[test]
fn a_tls_check_presents_the_client_certificate_the_server_requires() {
    rt::block_on(async {
        let tls = tls_backend(true);
        let ca = TempFile::new("ca", &tls.ca_pem);
        let cert = TempFile::new("cert", &tls.client_cert_pem);
        let key = TempFile::new("key", &tls.client_key_pem);
        let with = proxy_with_checks(&site(&tls, "localhost", &ca, Some((&cert, &key)), ", tls: true"));
        // Same backend, but the route has no client certificate: the server refuses the check.
        let without = proxy_with_checks(&site(&tls, "localhost", &ca, None, ", tls: true"));
        let (up, down) = client(move || (until_status(with, "a.test", 200), until_status(without, "a.test", 503))).await;
        let seen = tls.seen.borrow().clone();
        assert!(up, "with the client certificate the check passes");
        assert!(down, "without it the server refuses the check");
        assert!(seen.iter().any(|s| s.client_cert), "the server must have seen the client certificate: {seen:?}");
    });
}

#[test]
fn a_check_to_another_port_is_plain_unless_the_route_says_tls() {
    rt::block_on(async {
        let tls = tls_backend(false);
        let ca = TempFile::new("ca", &tls.ca_pem);
        // No `tls:` on a check that goes to another port: it does not inherit the server's TLS, so
        // a plain connect to the TLS port fails the check.
        let p = proxy_with_checks(&site(&tls, "localhost", &ca, None, ""));
        let down = client(move || until_status(p, "a.test", 503)).await;
        let seen = tls.seen.borrow().clone();
        assert!(down, "a plain check to a TLS port must fail");
        assert!(seen.is_empty(), "{seen:?}");
    });
}
