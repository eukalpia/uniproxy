//! `EditedCtx` must forward every `Ctx` capability of the base context. A missed method
//! silently returns the trait default (found in review: `http_auth` always failed).

use uniproxy_acl::ctx::{BackConn, Ctx, FrontConn, TlsSession};
use uniproxy_acl::fact::{Fact, Of, Stage};
use uniproxy_acl::sample::Sample;
use uniproxy_rules::{EditedCtx, Edits};

struct Base;

impl Ctx for Base {
    fn counter(&self, name: &str, _arg: Option<&str>) -> Option<i64> {
        (name == "be_conn").then_some(7)
    }
    fn fact(&self, which: Fact) -> Option<Sample<'_>> {
        match which {
            Fact::BackendName => Some(Sample::Str(b"app"[..].into())),
            Fact::Timeout(Stage::Server, _) => Some(Sample::Int(3000)),
            _ => None,
        }
    }
    fn http_auth(&self, list: &str) -> Option<&str> {
        (list == "staff").then_some("alice")
    }
    fn http_auth_groups(&self, _list: &str, f: &mut dyn FnMut(&[u8]) -> bool) -> bool {
        f(b"admins")
    }
    fn alpn(&self) -> Option<&[u8]> {
        Some(b"h2")
    }
    fn front_addrs(&self) -> Option<(std::net::SocketAddr, std::net::SocketAddr)> {
        Some(("192.0.2.9:4000".parse().unwrap(), "198.51.100.9:443".parse().unwrap()))
    }
    fn front_conn(&self) -> Option<FrontConn> {
        Some(FrontConn { http_major: 2, received_proxy: false, streams_limit: None })
    }
    fn tls_session(&self) -> Option<TlsSession> {
        Some(TlsSession { protocol: "TLSv1.3", cipher: Some("TLS_AES_128_GCM_SHA256"), key_bits: Some(128), resumed: true, curve: Some("X25519"), faults: Default::default() })
    }
    fn backend_conn(&self) -> Option<BackConn> {
        Some(BackConn {
            server_addr: "10.0.0.5:8080".parse().ok(),
            local_addr: None,
            server_id: 3,
            up: false,
            initial_weight: 10,
            weight: 0,
            reused: true,
            http2_streams: Some(100),
            tls: Some(TlsSession { protocol: "TLSv1.2", cipher: None, key_bits: None, resumed: false, curve: None, faults: Default::default() }),
        })
    }
    fn backend_alpn(&self) -> Option<&[u8]> {
        Some(b"http/1.1")
    }
    fn ssl_client_cert(&self) -> Option<&[u8]> {
        Some(b"the client's")
    }
    fn ssl_front_cert(&self) -> Option<&[u8]> {
        Some(b"ours")
    }
    fn spoe_disabled(&self, engine: &str) -> bool {
        engine == "waf"
    }
    fn spoe_total_ms(&self, engine: &str) -> u64 {
        if engine == "waf" { 42 } else { 0 }
    }
    fn spoe_session_done(&self, engine: &str) -> bool {
        engine == "iprep"
    }
}

#[test]
fn edited_ctx_forwards_counters_auth_and_connection_facts() {
    let edits = Edits::default();
    let e = EditedCtx::new(&Base, &edits);
    assert_eq!(e.counter("be_conn", None), Some(7));
    assert_eq!(e.http_auth("staff"), Some("alice"));
    assert!(e.http_auth_groups("staff", &mut |g| g == b"admins"));
    assert_eq!(e.alpn(), Some(&b"h2"[..]));
    assert_eq!(e.fact(Fact::BackendName), Some(Sample::Str(b"app"[..].into())));
    assert_eq!(e.fact(Fact::Timeout(Stage::Server, Of::Request)), Some(Sample::Int(3000)));
}

#[test]
fn edited_ctx_forwards_frontend_backend_and_tls_session_facts() {
    let edits = Edits::default();
    let e = EditedCtx::new(&Base, &edits);
    assert_eq!(e.front_addrs(), Some(("192.0.2.9:4000".parse().unwrap(), "198.51.100.9:443".parse().unwrap())));
    assert_eq!(e.front_conn().map(|f| f.http_major), Some(2));
    let tls = e.tls_session().expect("tls session");
    assert_eq!((tls.protocol, tls.cipher, tls.key_bits, tls.resumed), ("TLSv1.3", Some("TLS_AES_128_GCM_SHA256"), Some(128), true));
    let be = e.backend_conn().expect("backend");
    assert_eq!((be.server_id, be.up, be.weight, be.http2_streams), (3, false, 0, Some(100)));
    assert_eq!(be.tls.map(|t| t.protocol), Some("TLSv1.2"));
    assert_eq!(e.backend_alpn(), Some(&b"http/1.1"[..]));
    assert_eq!((e.ssl_client_cert(), e.ssl_front_cert()), (Some(&b"the client's"[..]), Some(&b"ours"[..])));
    assert!(e.spoe_disabled("waf"));
    assert!(!e.spoe_disabled("iprep"));
    assert_eq!(e.spoe_total_ms("waf"), 42);
    assert!(e.spoe_session_done("iprep"));
    assert!(!e.spoe_session_done("waf"));
}
