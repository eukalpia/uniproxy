use crate::support;

use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use support::*;
use uniproxy_buf::Buf;
use uniproxy_http::{Entrance, HttpOptions, HttpService, Worker, serve_https, serve_https_with};
use uniproxy_rt::{self as rt, LocalAccept, TcpListener, TcpStream};
use uniproxy_tls::{CertStore, RootsChoice, TlsClientStream, client_config, server_config};

/// HTTPS proxy for `yaml`, serving a self-signed certificate for `names`.
pub fn https_proxy(yaml: &str, names: &[&str]) -> SocketAddr {
    https_front(&service(yaml, HttpOptions::default()), names)
}

/// Serves `svc` over HTTPS on a fresh port of this thread.
pub fn https_front(svc: &Arc<HttpService>, names: &[&str]) -> SocketAddr {
    https_front_for(svc, names, b"http/1.1")
}

fn https_front_for(svc: &Arc<HttpService>, names: &[&str], protocol: &[u8]) -> SocketAddr {
    let mut store = CertStore::new();
    for n in names {
        let ck = rcgen::generate_simple_self_signed(vec![n.to_string()]).unwrap();
        store.add_pem(ck.cert.pem().as_bytes(), ck.signing_key.serialize_pem().as_bytes()).unwrap();
    }
    let tls = server_config(Arc::new(store), &[protocol]).unwrap();
    let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = l.local_addr().unwrap();
    rt::spawn(serve_https(LocalAccept::Own(l), Rc::new(Worker::new(svc.clone(), 0, None)), Arc::new(uniproxy_http::TlsConfigs::new(tls))));
    addr
}

/// One request over TLS with the given SNI; returns the raw response.
pub async fn tls_request(addr: SocketAddr, sni: &str, req: &[u8]) -> Vec<u8> {
    tls_request_until(addr, sni, req, |out| out.windows(4).any(|w| w == b"\r\n\r\n") && (out.ends_with(b"ok") || out.ends_with(b"\n"))).await
}

/// The same; reads until `whole` says that this is all, or until the end.
pub async fn tls_request_until(addr: SocketAddr, sni: &str, req: &[u8], whole: impl Fn(&[u8]) -> bool) -> Vec<u8> {
    let ccfg = client_config(RootsChoice::DangerousInsecureSkipVerifyForTestBackends, &[b"http/1.1"]).unwrap();
    let tcp = TcpStream::connect(addr).await.unwrap();
    let c = TlsClientStream::connect(tcp, ServerName::try_from(sni.to_string()).unwrap(), ccfg).await.unwrap();
    let (r, _) = c.send_all(Buf::from_vec(req.to_vec())).await;
    r.unwrap();
    let mut out = Vec::new();
    let mut buf = rt::buf_pool().get();
    while !whole(&out) {
        let (r, b) = c.recv(buf).await;
        buf = b;
        match r {
            Ok(n) if n > 0 => {
                out.extend_from_slice(buf.as_slice());
                buf.clear();
            }
            _ => break,
        }
    }
    out
}

#[test]
fn https_request_is_proxied_with_forwarded_proto_https() {
    rt::block_on(async {
        let b = backend(|_| ok("ok"));
        let p = https_proxy(&format!("sites:\n{}", site("a.test", b.addr)), &["a.test"]);
        let resp = tls_request(p, "a.test", b"GET / HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n").await;
        assert!(resp.starts_with(b"HTTP/1.1 200 OK\r\n"), "{}", String::from_utf8_lossy(&resp));
        assert!(resp.ends_with(b"ok"));
        assert_eq!(b.seen.borrow()[0].header("x-forwarded-proto").as_deref(), Some("https"));
    });
}

/// To end a connection over TLS takes a write, and the client must not decide how long that lasts.
#[test]
fn a_client_of_http2_that_takes_nothing_is_let_go() {
    use uniproxy_h2conn::{Connection, Settings};
    rt::block_on(async {
        let b = backend(|_| ok(&"x".repeat(16 << 20)));
        let opts = HttpOptions { write_timeout: Duration::from_millis(300), ..HttpOptions::default() };
        let svc = service(&format!("sites:\n{}", site("a.test", b.addr)), opts);
        let p = https_front_for(&svc, &["a.test"], b"h2");
        let tls = client_config(RootsChoice::DangerousInsecureSkipVerifyForTestBackends, &[b"h2"]).unwrap();
        let c = TlsClientStream::connect(TcpStream::connect(p).await.unwrap(), ServerName::try_from("a.test").unwrap(), tls).await.unwrap();
        let mut h2 = Connection::client(Settings { initial_window_size: 1 << 30, connection_window_size: 1 << 30, ..Settings::client() });
        h2.open(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"a.test"), (b":path", b"/")], true).unwrap();
        c.send_all(Buf::from_vec(h2.pending_output().to_vec())).await.0.unwrap();
        let open = || svc.overview().frontends[1].open();
        crate::support::h3c::until("the answer is on its way", || b.seen.borrow().len() == 1).await;
        assert_eq!(open(), 1);
        crate::support::h3c::until("the connection is over", || open() == 0).await;
        drop(c);
    });
}

#[test]
fn sni_and_host_for_different_sites_is_421() {
    rt::block_on(async {
        let a = backend(|_| ok("A"));
        let bb = backend(|_| ok("B"));
        let p = https_proxy(&format!("sites:\n{}{}", site("a.test", a.addr), site("b.test", bb.addr)), &["a.test", "b.test"]);
        let resp = tls_request(p, "a.test", b"GET / HTTP/1.1\r\nHost: b.test\r\n\r\n").await;
        assert!(resp.starts_with(b"HTTP/1.1 421 "), "{}", String::from_utf8_lossy(&resp));
        assert!(bb.seen.borrow().is_empty() && a.seen.borrow().is_empty());
    });
}

/// The value of response header `name` (case-insensitive) in a raw HTTP/1.1 response.
fn raw_header(resp: &[u8], name: &str) -> Option<String> {
    let text = String::from_utf8_lossy(resp);
    let head = text.split("\r\n\r\n").next()?;
    head.lines().skip(1).find_map(|l| {
        let (n, v) = l.split_once(':')?;
        n.eq_ignore_ascii_case(name).then(|| v.trim().to_string())
    })
}

#[test]
fn tls_facts_reach_request_rules_and_the_backend() {
    rt::block_on(async {
        let b = backend(|_| ok("ok"));
        let yaml = format!(
            "sites:\n  a.test:\n    to: [\"{}\"]\n    http_request:\n      - \"set-header X-Proto %[ssl_fc_protocol]\"\n      - \"set-header X-Cipher %[ssl_fc_cipher]\"\n      - \"set-header X-Keysize %[ssl_fc_use_keysize]\"\n      - \"set-header X-Sni %[ssl_fc_sni]\"\n      - \"set-header X-Early %[ssl_fc_has_early]\"\n",
            b.addr
        );
        let p = https_proxy(&yaml, &["a.test"]);
        let resp = tls_request(p, "a.test", b"GET / HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n").await;
        assert!(resp.starts_with(b"HTTP/1.1 200 OK\r\n"), "{}", String::from_utf8_lossy(&resp));
        let seen = b.seen.borrow();
        assert_eq!(seen[0].header("x-proto").as_deref(), Some("TLSv1.3"));
        let cipher = seen[0].header("x-cipher").expect("cipher header");
        assert!(
            matches!(cipher.as_str(), "TLS_AES_128_GCM_SHA256" | "TLS_AES_256_GCM_SHA384" | "TLS_CHACHA20_POLY1305_SHA256"),
            "{cipher}"
        );
        let keysize = seen[0].header("x-keysize").expect("keysize header");
        assert!(keysize == "128" || keysize == "256", "{keysize}");
        assert_eq!(seen[0].header("x-sni").as_deref(), Some("a.test"));
        assert_eq!(seen[0].header("x-early").as_deref(), Some("0"), "booleans render as 0 or 1");
    });
}

#[test]
fn backend_facts_reach_response_rules_over_https() {
    rt::block_on(async {
        let b = backend(|_| ok("ok"));
        let yaml = format!(
            "sites:\n  a.test:\n    to: [\"{}\"]\n    http_response:\n      - \"set-header X-Srv-Id %[srv_id]\"\n      - \"set-header X-Srv-Name %[srv_name]\"\n      - \"set-header X-Bc-Port %[bc_dst_port]\"\n      - \"set-header X-Bc-Http %[bc_http_major]\"\n      - \"set-header X-Fc-Http %[fc_http_major]\"\n      - \"set-header X-Fc-Proto %[ssl_fc_protocol]\"\n",
            b.addr
        );
        let p = https_proxy(&yaml, &["a.test"]);
        let resp = tls_request(p, "a.test", b"GET / HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n").await;
        assert!(resp.starts_with(b"HTTP/1.1 200 OK\r\n"), "{}", String::from_utf8_lossy(&resp));
        assert_eq!(raw_header(&resp, "x-srv-id").as_deref(), Some("1"));
        assert_eq!(raw_header(&resp, "x-srv-name"), Some(b.addr.to_string()));
        assert_eq!(raw_header(&resp, "x-bc-port"), Some(b.addr.port().to_string()));
        assert_eq!(raw_header(&resp, "x-bc-http").as_deref(), Some("1"));
        assert_eq!(raw_header(&resp, "x-fc-http").as_deref(), Some("1"));
        assert_eq!(raw_header(&resp, "x-fc-proto").as_deref(), Some("TLSv1.3"));
    });
}

/// The log sees the connection as the rules do: who the client is after the PROXY header, the
/// name it asked for, the session and the certificate.
#[test]
fn the_log_line_of_a_tls_request_has_the_facts_of_its_connection() {
    let path = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("https-log-{}.log", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let written = path.clone();
    rt::block_on(async move {
        let b = backend(|s| ok(&s.header("x-proxied").unwrap_or_default()));
        let yaml = format!(
            "log:\n  format: \"%ci:%cp %H %[ssl_fc_sni] %sslv %[ssl_fc_curve] %[ssl_f_s_dn(CN)] %[fc_rcvd_proxy]\"\nsites:\n  a.test:\n    to: [\"{}\"]\n    http_request:\n      - \"set-header X-Proxied %[fc_rcvd_proxy]%[src]\"\n",
            b.addr
        );
        let svc = service(&yaml, HttpOptions::default());
        let log = uniproxy_log::Logger::try_start(uniproxy_log::Sink::File(written.clone()), uniproxy_log::LogOptions::default()).unwrap();
        let ck = rcgen::generate_simple_self_signed(vec!["a.test".to_string()]).unwrap();
        let mut store = CertStore::new();
        store.add_pem(ck.cert.pem().as_bytes(), ck.signing_key.serialize_pem().as_bytes()).unwrap();
        let tls = server_config(Arc::new(store), &[b"http/1.1"]).unwrap();
        let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = l.local_addr().unwrap();
        let worker = Rc::new(Worker::new(svc, 0, Some(vec![log.handle()])));
        rt::spawn(serve_https_with(LocalAccept::Own(l), worker, Arc::new(uniproxy_http::TlsConfigs::new(tls)), Entrance { proxy_protocol: uniproxy_config::model::AcceptProxy::All, ..Entrance::default() }));

        let ccfg = client_config(RootsChoice::DangerousInsecureSkipVerifyForTestBackends, &[b"http/1.1"]).unwrap();
        let tcp = TcpStream::connect(addr).await.unwrap();
        tcp.send_all(Buf::from_vec(b"PROXY TCP4 203.0.113.7 192.0.2.1 4711 443\r\n".to_vec())).await.0.unwrap();
        let c = TlsClientStream::connect(tcp, ServerName::try_from("a.test").unwrap(), ccfg).await.unwrap();
        c.send_all(Buf::from_vec(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n".to_vec())).await.0.unwrap();
        let (r, answer) = c.recv(rt::buf_pool().get()).await;
        r.unwrap();
        assert!(answer.as_slice().starts_with(b"HTTP/1.1 200 "));
        logged(&written, 1).await;
        assert_eq!(b.seen.borrow()[0].header("x-proxied").as_deref(), Some("1203.0.113.7"));
    });
    let text = std::fs::read_to_string(&path).unwrap();
    let _ = std::fs::remove_file(&path);
    let host = uniproxy_io::hostname().unwrap();
    assert_eq!(text.trim_end(), format!("203.0.113.7:4711 {host} a.test TLSv1.3 x25519 rcgen self signed cert 1"));
}

/// A client that opens a connection and says nothing is not waited for as long as for the head of
/// a request.
#[test]
fn the_handshake_has_a_limit_of_its_own() {
    rt::block_on(async {
        let b = backend(|_| ok("ok"));
        let yaml = format!("limits: {{ header_timeout: 1m, handshake_timeout: 300ms }}\nsites:\n{}", site("a.test", b.addr));
        let p = https_proxy(&yaml, &["a.test"]);
        let took = client(move || {
            let began = std::time::Instant::now();
            assert!(closed(&mut connect(p)));
            began.elapsed()
        })
        .await;
        assert!((300..20_000).contains(&took.as_millis()), "{took:?}");
    });
}
