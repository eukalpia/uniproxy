//! TLS to backends (`https://` backends, `backend_tls`): verification on by default.

use crate::support;

use std::net::SocketAddr;
use std::sync::Arc;

use support::*;
use uniproxy_buf::Buf;
use uniproxy_http::HttpOptions;
use uniproxy_rt::{self as rt, TcpListener};
use uniproxy_tls::{CertStore, TlsStream, server_config};

/// A TLS backend for `name` (self-signed); answers every request with its SNI. Returns its
/// address and the certificate PEM, for `backend_tls.ca`.
fn tls_backend(name: &str) -> (SocketAddr, String) {
    let ck = rcgen::generate_simple_self_signed(vec![name.to_string()]).unwrap();
    let pem = ck.cert.pem();
    let mut store = CertStore::new();
    store.add_pem(pem.as_bytes(), ck.signing_key.serialize_pem().as_bytes()).unwrap();
    let tls = server_config(Arc::new(store), &[b"http/1.1"]).unwrap();
    let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = l.local_addr().unwrap();
    rt::spawn(async move {
        loop {
            let Ok((tcp, _)) = l.accept().await else { return };
            let tls = tls.clone();
            rt::spawn(async move {
                let Ok(s) = TlsStream::accept(tcp, tls, std::time::Duration::from_secs(5)).await else { return };
                let sni = s.sni().unwrap_or("-").to_string();
                let mut buf = rt::buf_pool().get();
                let mut seen = Vec::new();
                loop {
                    let (r, b) = s.recv(buf).await;
                    buf = b;
                    match r {
                        Ok(n) if n > 0 => {
                            seen.extend_from_slice(buf.as_slice());
                            buf.clear();
                        }
                        _ => return,
                    }
                    while let Some(i) = seen.windows(4).position(|w| w == b"\r\n\r\n") {
                        seen.drain(..i + 4);
                        let body = format!("tls:{sni}");
                        let resp = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{body}", body.len());
                        if s.send_all(Buf::from_vec(resp.into_bytes())).await.0.is_err() {
                            return;
                        }
                    }
                }
            });
        }
    });
    (addr, pem)
}

fn ca_file(tag: &str, pem: &str) -> String {
    let dir = std::env::temp_dir().join(format!("uniproxy-backend-tls-{}-{tag}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join("ca.pem");
    std::fs::write(&p, pem).unwrap();
    p.to_string_lossy().into_owned()
}

fn get(p: SocketAddr) -> Resp {
    one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap()
}

#[test]
fn https_backend_is_verified_against_the_given_ca_and_name() {
    rt::block_on(async {
        let (b, pem) = tls_backend("backend.internal");
        let ca = ca_file("ok", &pem);
        let p = proxy(
            &format!("sites:\n  a.test:\n    to: \"https://{b}\"\n    backend_tls: {{ ca: \"{ca}\", sni: backend.internal }}\n    health: off\n"),
            HttpOptions::default(),
        );
        let (r1, r2) = client(move || (get(p), get(p))).await;
        assert_eq!(r1.status, 200);
        assert_eq!(r1.body, b"tls:backend.internal", "SNI from backend_tls.sni");
        assert_eq!(r2.body, b"tls:backend.internal", "keep-alive over the TLS backend connection");
    });
}

#[test]
fn unverifiable_backends_are_refused_by_default() {
    rt::block_on(async {
        let (b, pem) = tls_backend("backend.internal");
        // Default roots (Mozilla): a self-signed backend fails the handshake.
        let p1 = proxy(&format!("sites:\n  a.test:\n    to: \"https://{b}\"\n    health: off\n"), HttpOptions::default());
        // The right CA but the wrong name: also refused.
        let ca = ca_file("wrongname", &pem);
        let p2 = proxy(
            &format!("sites:\n  a.test:\n    to: \"https://{b}\"\n    backend_tls: {{ ca: \"{ca}\", sni: other.internal }}\n    health: off\n"),
            HttpOptions::default(),
        );
        // Explicitly unverified (test stands only): accepted.
        let p3 = proxy(&format!("sites:\n  a.test:\n    to: \"https://{b}\"\n    backend_tls: {{ verify: false, sni: backend.internal }}\n    health: off\n"), HttpOptions::default());
        let (r1, r2, r3) = client(move || (get(p1), get(p2), get(p3))).await;
        assert_eq!(r1.status, 503, "unknown issuer must not be trusted");
        assert_eq!(r2.status, 503, "certificate for another name must not be trusted");
        assert_eq!(r3.status, 200);
    });
}

/// Two sites, one server address. The connection the careless site opened without checking the
/// certificate waits in the pool: the strict site must not send its request there.
#[test]
fn a_kept_unverified_connection_never_serves_a_route_that_verifies() {
    rt::block_on(async {
        let (b, _) = tls_backend("backend.internal");
        let p = proxy(
            &format!(
                "sites:\n  a.test:\n    to: \"https://{b}\"\n    backend_tls: {{ verify: false, sni: backend.internal }}\n    health: off\n  \
                 strict.test:\n    to: \"https://{b}\"\n    health: off\n"
            ),
            HttpOptions::default(),
        );
        let (careless, strict, again) = client(move || {
            let strict = || one(p, b"GET / HTTP/1.1\r\nHost: strict.test\r\n\r\n").unwrap();
            (get(p), strict(), get(p))
        })
        .await;
        assert_eq!(careless.status, 200);
        assert_eq!(strict.status, 503, "the certificate is not trusted, whoever connected first");
        assert_eq!(again.status, 200);
    });
}

#[test]
fn plain_http_scheme_and_tls_flag_parse() {
    let c = uniproxy_config::from_yaml(
        "sites:\n  a.test:\n    to: [\"http://127.0.0.1\", \"https://127.0.0.1\", { addr: \"127.0.0.1:8443\", tls: true }]\n",
        "t.yaml",
    )
    .unwrap();
    let uniproxy_config::model::Action::Proxy(p) = &c.sites[0].routes[0].action else { panic!() };
    let addrs: Vec<String> = p.backends.iter().map(|b| format!("{:?}/{}", b.addr, b.tls)).collect();
    assert_eq!(addrs, vec!["Ip(127.0.0.1:80)/false", "Ip(127.0.0.1:443)/true", "Ip(127.0.0.1:8443)/true"]);
}

#[test]
fn backend_tls_session_reaches_response_rules() {
    rt::block_on(async {
        let (b, pem) = tls_backend("backend.internal");
        let ca = ca_file("facts", &pem);
        let p = proxy(
            &format!(
                "sites:\n  a.test:\n    to: \"https://{b}\"\n    backend_tls: {{ ca: \"{ca}\", sni: backend.internal }}\n    health: off\n    http_response:\n      - \"set-header X-Bc-Proto %[ssl_bc_protocol]\"\n      - \"set-header X-Bc-Tls %[ssl_bc]\"\n"
            ),
            HttpOptions::default(),
        );
        let r = client(move || get(p)).await;
        assert_eq!(r.status, 200);
        assert_eq!(r.body, b"tls:backend.internal");
        assert_eq!(r.header("x-bc-proto").as_deref(), Some("TLSv1.3"));
        assert_eq!(r.header("x-bc-tls").as_deref(), Some("1"));
    });
}

/// Two servers of one route, each with a CA and a name of its own; the third shows a certificate
/// that nobody trusts for it, whatever the others trust.
#[test]
fn each_server_is_verified_by_its_own_settings() {
    rt::block_on(async {
        let ((one, pem_one), (two, pem_two), (three, _)) = (tls_backend("one.internal"), tls_backend("two.internal"), tls_backend("one.internal"));
        let (ca_one, ca_two) = (ca_file("own-one", &pem_one), ca_file("own-two", &pem_two));
        let p = proxy(
            &format!(
                "sites:\n  a.test:\n    to:\n      - {{ addr: \"{one}\", tls: true }}\n      - {{ addr: \"{two}\", tls: {{ ca: \"{ca_two}\", sni: two.internal }} }}\n      \
                 - {{ addr: \"{three}\", tls: {{ ca: \"{ca_two}\" }} }}\n    backend_tls: {{ ca: \"{ca_one}\", sni: one.internal }}\n    health: off\n    retries: 0\n"
            ),
            HttpOptions::default(),
        );
        let said = client(move || (0..6).map(|_| get(p)).map(|r| (r.status, String::from_utf8_lossy(&r.body).into_owned())).collect::<Vec<_>>()).await;
        let count = |status: u16, body: &str| said.iter().filter(|(s, b)| *s == status && (body.is_empty() || b == body)).count();
        assert_eq!((count(200, "tls:one.internal"), count(200, "tls:two.internal"), count(503, "")), (2, 2, 2), "{said:?}");
    });
}

/// HAProxy `sni req.hdr(host),host_only` and `sni-auto`: the server hears the name of each request,
/// and a kept connection serves only requests for the name that it was opened with.
#[test]
fn the_name_for_tls_can_come_from_the_request() {
    rt::block_on(async {
        let (b, pem) = tls_backend("*.sites.test");
        let ca = ca_file("of-request", &pem);
        let yaml = |tls: &str| {
            format!("sites:\n  \"*\":\n    http_request:\n      - set-header host other.sites.test if {{ path /other }}\n    to: \"https://{b}\"\n    backend_tls: {{ ca: \"{ca}\", {tls} }}\n    health: off\n")
        };
        let p = proxy(&yaml("sni: \"%[req.hdr(host),host_only]\""), HttpOptions::default());
        let ask = move |host: &str, path: &str| one(p, format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes()).unwrap();
        let said = client(move || {
            let hosts = [("a.sites.test", "/"), ("b.sites.test:8443", "/"), ("A.Sites.Test", "/"), ("a.sites.test", "/other"), ("a.sites.test", "/")];
            hosts.map(|(host, path)| {
                let r = ask(host, path);
                (r.status, String::from_utf8_lossy(&r.body).into_owned())
            })
        })
        .await;
        let ok = |name: &str| (200, format!("tls:{name}"));
        assert_eq!(said, [ok("a.sites.test"), ok("b.sites.test"), ok("a.sites.test"), ok("other.sites.test"), ok("a.sites.test")]);

        // The certificate has to have that name; without one the address counts, not nothing.
        let refused = client(move || [ask("a.example", "/").status, ask("[::1]", "/").status, ask("_", "/").status]).await;
        assert_eq!(refused, [503, 503, 503]);
    });
}
