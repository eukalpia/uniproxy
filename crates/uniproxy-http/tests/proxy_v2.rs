//! The fields of PROXY v2 headers over HTTP: those that a proxy in front has sent are seen by the
//! rules, and those that the configuration asks for (`proxy_v2`) go to the servers.

use crate::support;

use std::cell::RefCell;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use support::*;
use uniproxy_config::model::Address;
use uniproxy_core::proxy_protocol::{ProxyHeader, Tlvs, V2, fields_of, kind, parse};
use uniproxy_http::io::read_head;
use uniproxy_http::{Entrance, HttpOptions, HttpService, TlsConfigs, Worker, serve_http_with, serve_https_with};
use uniproxy_rt::{self as rt, LocalAccept, TcpListener};
use uniproxy_tls::{CertStore, RootsChoice, client_config, server_config};

const PROXY: Entrance = Entrance { proxy_protocol: uniproxy_config::model::AcceptProxy::All, idle_ping: None, proto: None, socket: None };

/// Per request: the PROXY fields of its connection and its head.
type Seen = Rc<RefCell<Vec<(Tlvs, String)>>>;

/// A server that expects a PROXY v2 header first on each connection, then answers.
fn server() -> (SocketAddr, Seen) {
    let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let (addr, seen) = (l.local_addr().unwrap(), Seen::default());
    let log = seen.clone();
    rt::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let log = log.clone();
            rt::spawn(async move {
                let mut buf = rt::buf_pool().get();
                let tlvs = loop {
                    let (got, back) = s.recv(buf).await;
                    buf = back;
                    assert!(got.unwrap() > 0);
                    if let Some((_, len)) = parse(buf.as_slice()).unwrap() {
                        let tlvs = fields_of(&buf.as_slice()[..len]);
                        buf.advance(len);
                        break tlvs;
                    }
                };
                let mut buf = Some(buf);
                while let Ok(n) = read_head(&s, &mut buf, 16 * 1024, Duration::from_secs(10)).await {
                    let head = String::from_utf8_lossy(&buf.as_ref().unwrap().as_slice()[..n]).into_owned();
                    buf.as_mut().unwrap().advance(n);
                    log.borrow_mut().push((tlvs.clone(), head));
                    let out = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec();
                    if s.send_all(uniproxy_buf::Buf::from_vec(out)).await.0.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (addr, seen)
}

fn site(server: SocketAddr, more: &str, rules: &str) -> Rc<Worker> {
    let yaml = format!("sites:\n  a.test:\n    to:\n      - addr: \"{server}\"\n        proxy_v2: {more}\n    http_request: [{rules}]\n");
    let config = uniproxy_config::from_yaml(&yaml, "t.yaml").unwrap_or_else(|e| panic!("{yaml}\n{e:?}"));
    let address = |a: &Address| match a {
        Address::Ip(sa) => Ok(*sa),
        other => Err(format!("{other:?}")),
    };
    let svc = HttpService::build(&config, HttpOptions::default(), address).unwrap_or_else(|e| panic!("{e}"));
    Rc::new(Worker::new(Arc::new(svc), 0, None))
}

fn listener() -> (LocalAccept, SocketAddr) {
    let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = l.local_addr().unwrap();
    (LocalAccept::Own(l), addr)
}

/// A header of a proxy in front, always for the same client.
fn header(fields: &[(u8, &[u8])]) -> Vec<u8> {
    let mut v2 = V2::to(Some(&ProxyHeader { src: "203.0.113.7:4000".parse().unwrap(), dst: "192.0.2.1:443".parse().unwrap() }));
    assert!(fields.iter().all(|(kind, value)| v2.field(*kind, value)));
    v2.done()
}

/// The proxy in front may send the first bytes of the client together with its header.
#[test]
fn a_header_and_the_client_hello_in_one_packet() {
    rt::block_on(async {
        let (addr, seen) = server();
        let w = site(
            addr,
            "{ send: [authority, tls, checksum], fields: { 0xE0: \"%[src]\" } }",
            r#""set-header X-Asked %[fc_pp_authority]", "set-header X-Zone %[fc_pp_tlv(0xEA)]", "set-header X-Told %[fc_rcvd_proxy]", "set-header X-Id %[fc_pp_unique_id]""#,
        );
        let mut store = CertStore::new();
        let ck = rcgen::generate_simple_self_signed(vec!["a.test".to_string()]).unwrap();
        store.add_pem(ck.cert.pem().as_bytes(), ck.signing_key.serialize_pem().as_bytes()).unwrap();
        let tls = server_config(Arc::new(store), &[b"http/1.1"]).unwrap();
        let (accept, front) = listener();
        rt::spawn(serve_https_with(accept, w, Arc::new(TlsConfigs::new(tls)), PROXY));
        let answer = client(move || {
            let config = client_config(RootsChoice::DangerousInsecureSkipVerifyForTestBackends, &[b"http/1.1"]).unwrap();
            let mut tls = rustls::ClientConnection::new(config, ServerName::try_from("a.test").unwrap()).unwrap();
            let mut first = header(&[(kind::AUTHORITY, b"asked.test"), (0xEA, b"eu"), (kind::UNIQUE_ID, b"front-17")]);
            tls.write_tls(&mut first).unwrap();
            let mut s = connect(front);
            s.write_all(&first).unwrap();
            let mut s = rustls::Stream::new(&mut tls, &mut s);
            s.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n").unwrap();
            let mut answer = Vec::new();
            let _ = s.read_to_end(&mut answer);
            String::from_utf8(answer).unwrap()
        })
        .await;
        assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
        let seen = seen.borrow();
        let (tlvs, head) = &seen[0];
        for line in ["x-asked: asked.test\r\n", "x-zone: eu\r\n", "x-told: 1\r\n", "x-id: front-17\r\n", "x-forwarded-for: 203.0.113.7\r\n"] {
            assert!(head.to_ascii_lowercase().contains(line), "{line:?} in {head}");
        }
        assert_eq!(tlvs.get(kind::AUTHORITY), Some(&b"asked.test"[..]), "the name in the header counts more than the SNI");
        assert_eq!(tlvs.get(kind::ALPN), Some(&b"http/1.1"[..]));
        assert_eq!(tlvs.get(kind::SSL_VERSION), Some(&b"TLSv1.3"[..]));
        assert_eq!(tlvs.get(0xE0), Some(&b"203.0.113.7"[..]));
        assert!(tlvs.get(kind::CRC32C).is_some());
    });
}

/// The same address and port, but not the same client: the connection to the server that was
/// opened for the first says who it is, and must not carry a request of the second.
#[test]
fn a_kept_connection_is_for_those_who_are_announced_alike() {
    rt::block_on(async {
        let (addr, seen) = server();
        let w = site(addr, "{ fields: { 0xE1: \"%[fc_pp_tlv(0xE1)]\" } }", "");
        let (accept, front) = listener();
        rt::spawn(serve_http_with(accept, w, PROXY));
        client(move || {
            for user in ["ann", "ann", "bob"] {
                let mut s = connect(front);
                s.write_all(&header(&[(0xE1, user.as_bytes())])).unwrap();
                s.write_all(format!("GET /{user} HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n").as_bytes()).unwrap();
                assert_eq!(read_resp(&mut s, &mut Vec::new(), false).unwrap().status, 200);
            }
        })
        .await;
        for (tlvs, head) in &*seen.borrow() {
            let user = std::str::from_utf8(tlvs.get(0xE1).unwrap()).unwrap();
            assert!(head.starts_with(&format!("GET /{user} ")), "{user} was announced for {head}");
        }
        assert_eq!(seen.borrow().len(), 3);
    });
}

#[test]
fn a_header_with_a_wrong_checksum_ends_the_connection() {
    rt::block_on(async {
        let (addr, seen) = server();
        let (accept, front) = listener();
        rt::spawn(serve_http_with(accept, site(addr, "{ send: [checksum] }", ""), PROXY));
        let got = client(move || {
            let mut s = connect(front);
            s.write_all(&header(&[(kind::CRC32C, b"\0\0\0\0")])).unwrap();
            let _ = s.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n");
            let mut got = Vec::new();
            let _ = s.read_to_end(&mut got);
            got
        })
        .await;
        assert!(got.is_empty() && seen.borrow().is_empty());
    });
}
