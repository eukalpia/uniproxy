mod support;

use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::Arc;

use rustls::pki_types::ServerName;
use support::*;
use uniproxy_buf::Buf;
use uniproxy_config::model::Address;
use uniproxy_http::{HttpOptions, HttpService, Worker, serve_https};
use uniproxy_rt::{self as rt, LocalAccept, TcpListener, TcpStream};
use uniproxy_tls::{CertStore, RootsChoice, TlsClientStream, client_config, server_config};

/// HTTPS proxy for `yaml`, serving a self-signed certificate for `names`.
fn https_proxy(yaml: &str, names: &[&str]) -> SocketAddr {
    let cfg = uniproxy_config::from_yaml(yaml, "t.yaml").unwrap();
    let svc = HttpService::build(&cfg, HttpOptions::default(), |a| match a {
        Address::Ip(sa) => Ok(*sa),
        o => Err(format!("{o:?}")),
    })
    .unwrap();
    let mut store = CertStore::new();
    for n in names {
        let ck = rcgen::generate_simple_self_signed(vec![n.to_string()]).unwrap();
        store.add_pem(ck.cert.pem().as_bytes(), ck.signing_key.serialize_pem().as_bytes()).unwrap();
    }
    let tls = server_config(Arc::new(store), &[b"http/1.1"]).unwrap();
    let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = l.local_addr().unwrap();
    rt::spawn(serve_https(LocalAccept::Own(l), Rc::new(Worker::new(Arc::new(svc), 0, None)), Arc::new(uniproxy_http::TlsConfigs::new(tls))));
    addr
}

/// One request over TLS with the given SNI; returns the raw response.
async fn tls_request(addr: SocketAddr, sni: &str, req: &[u8]) -> Vec<u8> {
    let ccfg = client_config(RootsChoice::DangerousInsecureSkipVerifyForTestBackends, &[b"http/1.1"]).unwrap();
    let tcp = TcpStream::connect(addr).await.unwrap();
    let c = TlsClientStream::connect(tcp, ServerName::try_from(sni.to_string()).unwrap(), ccfg).await.unwrap();
    let (r, _) = c.send_all(Buf::from_vec(req.to_vec())).await;
    r.unwrap();
    let mut out = Vec::new();
    let mut buf = rt::buf_pool().get();
    while !out.windows(4).any(|w| w == b"\r\n\r\n") || !out.ends_with(b"ok") && !out.ends_with(b"\n") {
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
