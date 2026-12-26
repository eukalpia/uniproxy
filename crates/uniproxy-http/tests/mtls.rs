//! Mutual TLS per site (`client_auth`): chosen by SNI after the ClientHello.

use crate::support;

use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::Arc;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use support::*;
use uniproxy_buf::Buf;
use uniproxy_config::model::Address;
use uniproxy_http::{HttpOptions, HttpService, TlsConfigs, Worker, serve_https};
use uniproxy_rt::{self as rt, TcpListener, TcpStream};
use uniproxy_tls::{CertStore, TlsClientStream, server_config, server_config_client_auth};

struct Pki {
    ca_pem: String,
    client_chain: Vec<CertificateDer<'static>>,
    client_key: PrivateKeyDer<'static>,
    server_cert_der: CertificateDer<'static>,
    store: Arc<CertStore>,
}

fn pki() -> Pki {
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params.distinguished_name.push(rcgen::DnType::CommonName, "Test Client CA");
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let issuer = rcgen::Issuer::new(ca_params, &ca_key);
    let client_key = rcgen::KeyPair::generate().unwrap();
    let mut cp = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    cp.distinguished_name.push(rcgen::DnType::CommonName, "alice");
    let client_cert = cp.signed_by(&client_key, &issuer).unwrap();
    let server = rcgen::generate_simple_self_signed(vec!["m.test".to_string(), "a.test".to_string()]).unwrap();
    // It is the default one too: a client may name nobody.
    let store = CertStore::from_pem(server.cert.pem().as_bytes(), server.signing_key.serialize_pem().as_bytes()).unwrap();
    Pki {
        ca_pem: ca_cert.pem(),
        client_chain: vec![client_cert.der().clone()],
        client_key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(client_key.serialize_der())),
        server_cert_der: server.cert.der().clone(),
        store: Arc::new(store),
    }
}

fn mtls_proxy(pki: &Pki, backend: SocketAddr) -> SocketAddr {
    let yaml = format!(
        "sites:\n  m.test:\n    to: [\"{backend}\"]\n    client_auth: {{ ca: /unused.pem }}\n    http_request:\n      - \"set-header X-Client-Cert %[ssl_c_used]\"\n  a.test:\n    to: [\"{backend}\"]\n    http_request:\n      - \"set-header X-Shown %[ssl_f_der,hex]\"\n      - \"set-header X-Curve %[ssl_fc_curve]\"\n    http_response:\n      - \"set-header X-Names %[ssl_f_s_dn(CN)],%[ssl_fc_curve],%[ssl_bc_curve]\"\n"
    );
    let cfg = uniproxy_config::from_yaml(&yaml, "t.yaml").unwrap();
    let svc = HttpService::build(&cfg, HttpOptions::default(), |a| match a {
        Address::Ip(sa) => Ok(*sa),
        o => Err(format!("{o:?}")),
    })
    .unwrap();
    let mut tls = TlsConfigs::new(server_config(pki.store.clone(), ALPN).unwrap());
    tls.add("m.test", asking(pki, &pki.ca_pem, true));
    listen(Arc::new(svc), tls)
}

const ALPN: &[&[u8]] = &[b"http/1.1"];

/// A configuration that asks for certificates of this CA.
fn asking(pki: &Pki, ca_pem: &str, required: bool) -> Arc<rustls::ServerConfig> {
    server_config_client_auth(pki.store.clone(), ALPN, ca_pem.as_bytes(), required, uniproxy_tls::TLS_1_2_AND_UP).unwrap()
}

fn listen(svc: Arc<HttpService>, tls: TlsConfigs) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = l.local_addr().unwrap();
    rt::spawn(serve_https(uniproxy_rt::LocalAccept::Own(l), Rc::new(Worker::new(svc, 0, None)), Arc::new(tls)));
    addr
}

/// One request; `Err` when the TLS handshake fails.
async fn request(pki: &Pki, addr: SocketAddr, sni: Option<&str>, host: &str, with_cert: bool) -> Result<Vec<u8>, String> {
    answer(pki, addr, sni, with_cert, format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n")).await
}

/// The answer to `req`, the last request of its connection.
async fn answer(pki: &Pki, addr: SocketAddr, sni: Option<&str>, with_cert: bool, req: String) -> Result<Vec<u8>, String> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(pki.server_cert_der.clone()).unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let b = rustls::ClientConfig::builder_with_provider(provider).with_safe_default_protocol_versions().unwrap().with_root_certificates(roots);
    let mut cfg = if with_cert {
        b.with_client_auth_cert(pki.client_chain.clone(), pki.client_key.clone_key()).unwrap()
    } else {
        b.with_no_client_auth()
    };
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    if sni.is_none() {
        cfg.enable_sni = false;
    }
    let tcp = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
    let name = ServerName::try_from(sni.unwrap_or("a.test").to_string()).unwrap();
    let c = TlsClientStream::connect(tcp, name, Arc::new(cfg)).await.map_err(|e| e.to_string())?;
    c.send_all(Buf::from_vec(req.into_bytes())).await.0.map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    let mut buf = rt::buf_pool().get();
    loop {
        let (r, b) = c.recv(buf).await;
        buf = b;
        match r {
            Ok(n) if n > 0 => {
                out.extend_from_slice(buf.as_slice());
                buf.clear();
            }
            Ok(_) => return Ok(out),
            Err(e) if out.is_empty() => return Err(e.to_string()),
            Err(_) => return Ok(out),
        }
    }
}

#[test]
fn client_certificates_are_required_only_for_the_site_that_asks() {
    rt::block_on(async {
        let pki = pki();
        let b = backend(|s| ok(&s.header("x-client-cert").unwrap_or_default()));
        let p = mtls_proxy(&pki, b.addr);
        let with = request(&pki, p, Some("m.test"), "m.test", true).await.expect("handshake with a client cert");
        assert!(with.starts_with(b"HTTP/1.1 200"), "{}", String::from_utf8_lossy(&with));
        assert!(with.ends_with(b"1"), "ssl_c_used: {}", String::from_utf8_lossy(&with));
        let without = request(&pki, p, Some("m.test"), "m.test", false).await;
        assert!(without.is_err() || without.as_ref().is_ok_and(|r| r.is_empty()), "served without a client cert: {without:?}");
        let other = request(&pki, p, Some("a.test"), "a.test", false).await.expect("a site without client_auth");
        assert!(other.starts_with(b"HTTP/1.1 200"));
        // Without SNI the default configuration asks for nothing, and the site is not served.
        let nameless = request(&pki, p, None, "m.test", false).await.unwrap();
        assert!(nameless.starts_with(b"HTTP/1.1 421"), "{}", String::from_utf8_lossy(&nameless));
        assert_eq!(b.seen.borrow().len(), 2, "only the two allowed requests reached the backend");
    });
}

/// `*` asks for certificates of one CA, `m.test` and `a.test` for those of another. A client that
/// names nobody in its handshake is met by `*`: what it shows there says nothing to the others.
#[test]
fn a_certificate_counts_only_where_it_was_asked_for() {
    rt::block_on(async {
        let (theirs, ours) = (pki(), pki());
        let b = backend(|_| ok("secret"));
        let auth = |verify| format!("    to: [\"{}\"]\n    client_auth: {{ ca: /unused.pem, verify: {verify} }}\n", b.addr);
        let yaml = format!("sites:\n  \"*\":\n{}  m.test:\n{}  a.test:\n{}", auth("required"), auth("required"), auth("optional"));
        let mut tls = TlsConfigs::new(server_config(ours.store.clone(), ALPN).unwrap());
        tls.add("*", asking(&ours, &ours.ca_pem, true));
        tls.add("m.test", asking(&ours, &theirs.ca_pem, true));
        tls.add("a.test", asking(&ours, &theirs.ca_pem, false));
        let p = listen(service(&yaml, HttpOptions::default()), tls);
        let status = async |sni, host| {
            let answer = request(&ours, p, sni, host, true).await.unwrap_or_else(|e| panic!("{sni:?} {host}: {e}"));
            String::from_utf8_lossy(&answer[9..12]).into_owned()
        };
        assert_eq!(status(None, "other.test").await, "200", "the site that met the client");
        for host in ["m.test", "a.test"] {
            assert_eq!(status(None, host).await, "421", "{host}");
        }
        assert_eq!(b.seen.borrow().len(), 1);
    });
}

/// Also after a rule has changed the request, and in the rules for the response.
#[test]
fn the_rules_see_the_session_and_the_certificate_that_the_client_is_shown() {
    rt::block_on(async {
        let pki = pki();
        let b = backend(|s| ok(&format!("{} {}", s.header("x-shown").unwrap_or_default(), s.header("x-curve").unwrap_or_default())));
        let p = mtls_proxy(&pki, b.addr);
        let said = request(&pki, p, Some("a.test"), "a.test", false).await.expect("an answer");
        let said = String::from_utf8_lossy(&said).to_lowercase();
        let shown: String = pki.server_cert_der.iter().map(|b| format!("{b:02x}")).collect();
        assert!(said.ends_with(&format!("{shown} x25519")), "{said}");
        assert!(said.contains("\r\nx-names: rcgen self signed cert,x25519,\r\n"), "{said}");
    });
}

/// Who shows a certificate is known by it: a form of the statistics page is good for whom the page was made.
#[test]
fn a_form_of_the_statistics_is_for_the_certificate_that_the_page_was_shown_to() {
    rt::block_on(async {
        let (ann, other) = (pki(), pki());
        let cas = format!("{}{}", ann.ca_pem, other.ca_pem);
        let mut tls = TlsConfigs::new(server_config(ann.store.clone(), ALPN).unwrap());
        tls.add("m.test", asking(&ann, &cas, true));
        // (The same server, seen by another client.)
        let bob = Pki { server_cert_der: ann.server_cert_der.clone(), ..other };
        let yaml = "sites:\n  m.test:\n    client_auth: { ca: /unused.pem }\n    routes:\n      - stats: { uri: /stats, admin: [\"if { ssl_c_used }\"] }\n      - { name: api, path: /*, health: off, to: [{ addr: \"127.0.0.1:1\", name: web1 }] }\n";
        let svc = service(yaml, HttpOptions::default());
        svc.show_statistics(Arc::new(uniproxy_admin::StatsKeeper::new(vec![svc.overview()], 1))).unwrap();
        let p = listen(svc, tls);
        let ask = async |who: &Pki, line: &str, body: &str| {
            let req = format!("{line} HTTP/1.1\r\nHost: m.test\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}", body.len());
            String::from_utf8(answer(who, p, Some("m.test"), true, req).await.expect("an answer")).unwrap()
        };
        let page = ask(&ann, "GET /stats", "").await;
        let token = page.split_once("name=\"token\" value=\"").expect("a form").1.split_once('"').unwrap().0;
        let form = format!("s=web1&b=api&action=drain&token={token}");
        for (who, told) in [(&bob, ";st=DENY"), (&ann, ";st=DONE")] {
            let said = ask(who, "POST /stats", &form).await;
            assert!(said.starts_with("HTTP/1.1 303") && said.contains(told), "{told}: {said}");
        }
    });
}
