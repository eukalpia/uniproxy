//! Rules that turn a client away, and those that say who it is, on a TCP listener.

use std::cell::RefCell;
use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::rc::Rc;
use std::time::Duration;

use uniproxy_core::tcp::{SendProxy, TcpProxyConfig};
use uniproxy_rt as rt;

use crate::tcp::{announcing_proxy, cfg, client, expect_header, recording_backend, rules};

/// What a client gets that sends `hello` to a listener with these rules, and what the servers got.
fn visit(texts: &'static [&'static str], hello: &'static [u8]) -> (std::io::Result<Vec<u8>>, Vec<Vec<u8>>) {
    rt::block_on(async move {
        let log = Rc::new(RefCell::new(Vec::new()));
        let p = announcing_proxy(recording_backend(log.clone()), SendProxy::V2, TcpProxyConfig { rules: rules(texts), ..cfg() });
        let got = client(move || {
            let mut s = TcpStream::connect(p)?;
            s.set_read_timeout(Some(Duration::from_secs(5)))?;
            // It fails if the proxy was faster. A reset is told only once, here or by the read.
            if let Err(e) = s.write_all(hello)
                && e.kind() == ErrorKind::ConnectionReset
            {
                return Err(e);
            }
            let _ = s.shutdown(Shutdown::Write);
            let mut got = Vec::new();
            s.read_to_end(&mut got).map(|_| got)
        })
        .await;
        (got, log.take())
    })
}

/// A reset leaves nothing behind here, where an orderly end would wait for the client.
#[test]
fn a_client_that_is_turned_away_gets_a_reset_whichever_rule_does_it() {
    let lists: [&'static [&'static str]; 4] = [
        &["connection reject"],
        &["session reject"],
        &["content reject"],
        &["inspect-delay 5s", "content reject if { req.len ge 5 }"],
    ];
    for texts in lists {
        let (got, servers) = visit(texts, b"hello");
        assert!(servers.is_empty(), "{texts:?}");
        match got {
            Err(e) => assert_eq!(e.kind(), ErrorKind::ConnectionReset, "{texts:?}"),
            // Other systems cannot break off a connection at once.
            Ok(got) => assert!(got.is_empty() && !cfg!(target_os = "linux"), "{texts:?}: {got:?}"),
        }
    }
}

#[test]
fn a_client_that_is_dropped_never_gets_an_answer() {
    let lists: [&'static [&'static str]; 3] = [&["connection silent-drop"], &["session silent-drop rst-ttl 2"], &["content silent-drop"]];
    for texts in lists {
        let (got, servers) = visit(texts, b"hello");
        assert!(servers.is_empty() && got.unwrap_or_default().is_empty(), "{texts:?}");
    }
}

#[test]
fn the_server_is_told_of_the_addresses_that_the_rules_have_set() {
    let texts = &[
        "connection set-src str(192.0.2.1)",
        "session set-src-port int(1111) if { src 192.0.2.1 }",
        "content set-dst str(198.51.100.8)",
        "content set-dst-port dst_port,mul(0),add(99)",
        "content set-src str(192.0.2.3) if { src 192.0.2.1 } { src_port 1111 }",
    ];
    let (got, servers) = visit(texts, b"hello");
    assert_eq!(got.unwrap(), b"ok");
    let (head, rest) = expect_header(&servers[0]);
    assert_eq!((head.src, head.dst), ("192.0.2.3:1111".parse().unwrap(), "198.51.100.8:99".parse().unwrap()));
    assert_eq!(rest, b"hello");
}

#[test]
fn a_rule_expects_a_proxy_header_of_some_clients() {
    const HELLO: &[u8] = b"PROXY TCP4 203.0.113.7 198.51.100.1 4242 443\r\nhello";
    let (_, servers) = visit(&["connection expect-proxy layer4 if { src 127.0.0.1 }", "session set-src-port int(5) if { src 203.0.113.7 }"], HELLO);
    let (head, rest) = expect_header(&servers[0]);
    assert_eq!((head.src, rest.as_slice()), ("203.0.113.7:5".parse().unwrap(), &b"hello"[..]));
    // The others send what they want.
    let (_, servers) = visit(&["connection expect-proxy layer4 if { src 192.0.2.1 }"], HELLO);
    assert_eq!(expect_header(&servers[0]).1, HELLO);
}

/// The type of service is set on the socket of the client, which goes on as if nothing had been.
#[test]
fn a_rule_on_the_packets_does_not_disturb_the_client() {
    let (got, servers) = visit(&["connection set-fc-tos 0x20", "content set-fc-tos 0x48"], b"hello");
    assert_eq!((got.unwrap().as_slice(), servers.len()), (&b"ok"[..], 1));
}
