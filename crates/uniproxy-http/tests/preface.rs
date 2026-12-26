//! Over TLS the protocol is settled in the handshake (RFC 9113 3.3): nobody changes it afterwards by
//! beginning with the preface of HTTP/2.

use crate::support;

use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::Arc;

use rustls::pki_types::ServerName;
use support::*;
use uniproxy_buf::Buf;
use uniproxy_config::model::HttpProto;
use uniproxy_h2conn::{Connection, Event, Settings};
use uniproxy_http::{Entrance, HttpOptions, TlsConfigs, Worker, serve_https_with};
use uniproxy_rt::{self as rt, LocalAccept, TcpListener, TcpStream};
use uniproxy_tls::{CertStore, RootsChoice, TlsClientStream, client_config, server_config};

fn front_with(b: SocketAddr, alpn: &[&[u8]], proto: Option<HttpProto>) -> SocketAddr {
    let svc = service(&format!("sites:\n{}", site("a.test", b)), HttpOptions::default());
    let own = rcgen::generate_simple_self_signed(vec!["a.test".to_string()]).unwrap();
    let mut store = CertStore::new();
    store.add_pem(own.cert.pem().as_bytes(), own.signing_key.serialize_pem().as_bytes()).unwrap();
    let tls = Arc::new(TlsConfigs::new(server_config(Arc::new(store), alpn).unwrap()));
    let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let p = l.local_addr().unwrap();
    rt::spawn(serve_https_with(LocalAccept::Own(l), Rc::new(Worker::new(svc, 0, None)), tls, Entrance { proto, ..Entrance::default() }));
    p
}

/// Speaks HTTP/2 over TLS, where the handshake has offered `alpn`: the status of the answer, or what came
/// instead of HTTP/2.
async fn over_http2(p: SocketAddr, alpn: &[&[u8]]) -> Result<String, String> {
    let tls = client_config(RootsChoice::DangerousInsecureSkipVerifyForTestBackends, alpn).unwrap();
    let c = TlsClientStream::connect(TcpStream::connect(p).await.unwrap(), ServerName::try_from("a.test").unwrap(), tls).await.unwrap();
    let mut h2 = Connection::client(Settings::client());
    h2.open(&[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"a.test"), (b":path", b"/")], true).unwrap();
    let mut all = Vec::new();
    loop {
        let out = h2.pending_output().to_vec();
        h2.consume_output(out.len());
        if !out.is_empty() {
            let _ = c.send_all(Buf::from_vec(out)).await;
        }
        let (Ok(1..), bytes) = c.recv(rt::buf_pool().get()).await else { return Err("the end".into()) };
        all.extend_from_slice(bytes.as_slice());
        if all.starts_with(b"HTTP/1.1") {
            return Err(String::from_utf8_lossy(&all[..12]).into_owned());
        }
        let n = h2.feed(&all, 0).map_err(|e| e.to_string())?;
        all.drain(..n);
        while let Some(event) = h2.poll_event() {
            if let Event::Response { headers, .. } = event {
                return Ok(headers.iter().find(|(n, _)| *n == b":status").map(|(_, v)| String::from_utf8_lossy(v).into_owned()).unwrap());
            }
        }
    }
}

#[test]
fn the_preface_over_tls_needs_the_handshake_to_have_said_so() {
    rt::block_on(async {
        let b = backend(|_| ok("ok"));
        let (h1, h2): (&[u8], &[u8]) = (b"http/1.1", b"h2");
        let no = Err("HTTP/1.1 400".to_string());
        // The client has agreed to HTTP/1.1, or to nothing, whatever the listener would have taken.
        for listener in [&[h1][..], &[h2, h1]] {
            let p = front_with(b.addr, listener, None);
            assert_eq!(over_http2(p, &[h1]).await, no);
            assert_eq!(over_http2(p, &[]).await, no);
        }
        assert!(b.seen.borrow().is_empty());
        // A listener that speaks nothing else leaves nothing to agree on.
        let only = front_with(b.addr, &[h2], Some(HttpProto::H2));
        assert_eq!(over_http2(only, &[]).await, Ok("200".into()));
        assert_eq!(over_http2(only, &[h2]).await, Ok("200".into()));
    });
}
