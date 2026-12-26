//! The lines of a crt-list on the HTTPS listener, with real handshakes: which line a name goes to,
//! what a client must show, and that a certificate of another group does not open a host.

use crate::support::*;

use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::Arc;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use uniproxy_buf::Buf;
use uniproxy_config::model::Address;
use uniproxy_http::{HttpOptions, HttpService, TlsConfigs, Worker, serve_https};
use uniproxy_rt::{self as rt, TcpListener, TcpStream};
use uniproxy_tls::{
    CertStore, ClientAuthPem, ClientCert, CrtList, CrtResolver, CrtRouter, CrtShared, Filter, ListedCert, ListenerTls,
    ReloadableCerts, TlsParams, server_config_params,
};

const ALPN: &[&[u8]] = &[b"http/1.1"];

/// A CA with a client certificate signed by it; the CA's PEM is for the configuration.
struct Client {
    ca_pem: String,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
}

fn client_of_new_ca() -> Client {
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params.distinguished_name.push(rcgen::DnType::CommonName, "Test Client CA");
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let issuer = rcgen::Issuer::new(ca_params, &ca_key);
    let key = rcgen::KeyPair::generate().unwrap();
    let mut cp = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    cp.distinguished_name.push(rcgen::DnType::CommonName, "alice");
    let cert = cp.signed_by(&key, &issuer).unwrap();
    Client {
        ca_pem: ca_cert.pem(),
        chain: vec![cert.der().clone()],
        key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
    }
}

/// A self-signed certificate for `names`: its PEM pair, and its DER to trust it by.
struct Server {
    cert: Vec<u8>,
    key: Vec<u8>,
    der: CertificateDer<'static>,
}

fn server(names: &[&str]) -> Server {
    let ck = rcgen::generate_simple_self_signed(names.iter().map(|n| n.to_string()).collect::<Vec<_>>()).unwrap();
    Server { cert: ck.cert.pem().into_bytes(), key: ck.signing_key.serialize_pem().into_bytes(), der: ck.cert.der().clone() }
}

/// A line of the list: its certificate, its SNI filters, what it asks of clients, its group.
fn line(s: &Server, filters: &[&str], client: ClientCert, group: usize) -> ListedCert {
    let filters = filters
        .iter()
        .map(|f| match f.strip_prefix('!') {
            Some(rest) => Filter { name: rest.to_string(), negated: true },
            None => Filter { name: f.to_string(), negated: false },
        })
        .collect();
    ListedCert { file: "line.pem".into(), cert: s.cert.clone(), key: s.key.clone(), filters, client, group }
}

/// What a group asks of its clients: none, or the CA of `ca_pem`.
struct Group {
    ca_pem: Option<String>,
    required: bool,
}

/// The HTTPS listener with `lines`, the groups `1..`, and a site for each name the tests use.
fn proxy(lines: Vec<ListedCert>, groups: &[Group], names: &[&str], backend: SocketAddr) -> (SocketAddr, Arc<CrtShared>, Arc<CrtRouter>) {
    proxy_with_store(lines, groups, names, backend, Arc::new(ReloadableCerts::new(CertStore::new())))
}

/// [`proxy`] with the certificate store of the listener given.
fn proxy_with_store(
    lines: Vec<ListedCert>,
    groups: &[Group],
    names: &[&str],
    backend: SocketAddr,
    store: Arc<ReloadableCerts>,
) -> (SocketAddr, Arc<CrtShared>, Arc<CrtRouter>) {
    let sites: String = names.iter().map(|n| format!("  \"{n}\":\n    to: [\"{backend}\"]\n")).collect();
    proxy_sites(lines, groups, &sites, store, Vec::new())
}

/// The listener with `lines` and the sites that `sites` (YAML) gives, and the configurations that
/// `site_configs` gives to hosts (a site with client certificates, as the program builds it).
fn proxy_sites(
    lines: Vec<ListedCert>,
    groups: &[Group],
    sites: &str,
    store: Arc<ReloadableCerts>,
    site_configs: Vec<(&str, Arc<rustls::ServerConfig>)>,
) -> (SocketAddr, Arc<CrtShared>, Arc<CrtRouter>) {
    let shared = CrtShared::new(CrtList::new(lines, store).unwrap());
    let params = TlsParams::default();
    let default = server_config_params(Arc::new(CrtResolver::new(shared.clone(), 0)), ALPN, &params, None).unwrap();
    let mut configs = vec![ListenerTls::Fixed(default.clone())];
    for (i, g) in groups.iter().enumerate() {
        let resolver = Arc::new(CrtResolver::new(shared.clone(), i + 1));
        let cfg = match &g.ca_pem {
            Some(ca) => {
                let auth = ClientAuthPem { ca_pem: ca.as_bytes(), required: g.required, crl_pem: None, verify_pem: None, ignored: Default::default() };
                server_config_params(resolver, ALPN, &params, Some(auth)).unwrap()
            }
            None => server_config_params(resolver, ALPN, &params, None).unwrap(),
        };
        configs.push(ListenerTls::Fixed(cfg));
    }
    let cfg = uniproxy_config::from_yaml(&format!("sites:\n{sites}"), "t.yaml").unwrap();
    let svc = HttpService::build(&cfg, HttpOptions::default(), |a| match a {
        Address::Ip(sa) => Ok(*sa),
        o => Err(format!("{o:?}")),
    })
    .unwrap()
    .with_crt_lists(shared.clone());
    // The router keeps the groups from 1 on; group 0 is the default configuration.
    configs.remove(0);
    let router = Arc::new(CrtRouter::new(shared.clone(), configs));
    let mut tls = TlsConfigs::new(default).with_crt(router.clone());
    for (host, cfg) in site_configs {
        tls.add(host, cfg);
    }
    let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = l.local_addr().unwrap();
    rt::spawn(serve_https(uniproxy_rt::LocalAccept::Own(l), Rc::new(Worker::new(Arc::new(svc), 0, None)), Arc::new(tls)));
    (addr, shared, router)
}

/// One request: the SNI (none: the client sends no name), the Host header, and the client
/// certificate it shows. `Err`: the handshake failed.
async fn request(
    trusted: &[&Server],
    addr: SocketAddr,
    sni: Option<&str>,
    host: &str,
    cert: Option<&Client>,
) -> Result<Vec<u8>, String> {
    let mut roots = rustls::RootCertStore::empty();
    for s in trusted {
        roots.add(s.der.clone()).unwrap();
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let b = rustls::ClientConfig::builder_with_provider(provider).with_safe_default_protocol_versions().unwrap().with_root_certificates(roots);
    let mut cfg = match cert {
        Some(c) => b.with_client_auth_cert(c.chain.clone(), c.key.clone_key()).unwrap(),
        None => b.with_no_client_auth(),
    };
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    cfg.enable_sni = sni.is_some();
    let tcp = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
    let name = ServerName::try_from(sni.unwrap_or("a.test").to_string()).unwrap();
    let c = uniproxy_tls::TlsClientStream::connect(tcp, name, Arc::new(cfg)).await.map_err(|e| e.to_string())?;
    let req = format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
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

fn status(r: &Result<Vec<u8>, String>) -> String {
    match r {
        Ok(out) => String::from_utf8_lossy(out).lines().next().unwrap_or_default().to_string(),
        Err(e) => format!("handshake: {e}"),
    }
}

/// `x.a.test` is an exact line that asks for nothing; `*.a.test` asks for the CA's certificates.
/// A name that the exact line takes is served to anyone; the wildcard names are not.
#[test]
fn an_exact_line_is_not_asked_and_a_wildcard_line_with_required_is() {
    rt::block_on(async {
        let (s_x, s_w) = (server(&["x.a.test"]), server(&["*.a.test"]));
        let ca = client_of_new_ca();
        let b = backend(|_| ok("secret"));
        let lines = vec![line(&s_x, &["x.a.test"], ClientCert::Never, 0), line(&s_w, &["*.a.test"], ClientCert::Required, 1)];
        let groups = [Group { ca_pem: Some(ca.ca_pem.clone()), required: true }];
        let (p, _, _) = proxy(lines, &groups, &["x.a.test", "y.a.test"], b.addr);

        let plain = request(&[&s_x, &s_w], p, Some("x.a.test"), "x.a.test", None).await;
        assert!(status(&plain).ends_with("200 OK"), "exact line, no client cert: {}", status(&plain));

        let refused = request(&[&s_x, &s_w], p, Some("y.a.test"), "y.a.test", None).await;
        assert!(refused.is_err(), "wildcard line requires a client certificate: {}", status(&refused));

        let shown = request(&[&s_x, &s_w], p, Some("y.a.test"), "y.a.test", Some(&ca)).await;
        assert!(status(&shown).ends_with("200 OK"), "{}", status(&shown));
    });
}

/// `a.test` and `b.test` each ask for the certificates of their own CA. A client with the
/// certificate of CA A that asks for `a.test` and then sends `Host: b.test` gets 421: the
/// certificate came in the handshake of another group. Without SNI the default line asks too.
#[test]
fn a_certificate_of_another_group_does_not_open_the_host() {
    rt::block_on(async {
        let (s_a, s_b) = (server(&["a.test"]), server(&["b.test"]));
        let (ca_a, ca_b) = (client_of_new_ca(), client_of_new_ca());
        let b = backend(|_| ok("secret"));
        let lines = vec![line(&s_a, &["a.test"], ClientCert::Required, 1), line(&s_b, &["b.test"], ClientCert::Required, 2)];
        let groups = [
            Group { ca_pem: Some(ca_a.ca_pem.clone()), required: true },
            Group { ca_pem: Some(ca_b.ca_pem.clone()), required: true },
        ];
        let (p, _, _) = proxy(lines, &groups, &["a.test", "b.test"], b.addr);
        let trusted = [&s_a, &s_b];

        let own = request(&trusted, p, Some("a.test"), "a.test", Some(&ca_a)).await;
        assert!(status(&own).ends_with("200 OK"), "{}", status(&own));
        let crossed = request(&trusted, p, Some("a.test"), "b.test", Some(&ca_a)).await;
        assert!(status(&crossed).ends_with("421 Misdirected Request"), "{}", status(&crossed));
        let other_ca = request(&trusted, p, Some("b.test"), "b.test", Some(&ca_a)).await;
        assert!(other_ca.is_err(), "CA A does not verify in the group of b.test: {}", status(&other_ca));
        let own_b = request(&trusted, p, Some("b.test"), "b.test", Some(&ca_b)).await;
        assert!(status(&own_b).ends_with("200 OK"), "{}", status(&own_b));

        let nameless = request(&trusted, p, None, "a.test", None).await;
        assert!(nameless.is_err(), "no SNI and no certificate: the default line asks: {}", status(&nameless));
        let nameless_shown = request(&trusted, p, None, "b.test", Some(&ca_a)).await;
        assert!(status(&nameless_shown).ends_with("421 Misdirected Request"), "{}", status(&nameless_shown));
        assert_eq!(b.seen.borrow().len(), 2, "only the two own requests reached the backend");
    });
}

/// A line added while the proxy runs (`add ssl crt-list`): the next handshake knows its name, and
/// no restart is needed. The group of the line is pushed first, then the list that names it.
#[test]
fn a_name_added_at_run_time_is_served_to_the_next_handshake() {
    rt::block_on(async {
        let (s_x, s_new) = (server(&["x.a.test"]), server(&["new.test"]));
        let b = backend(|_| ok("secret"));
        let (p, shared, router) = proxy(vec![line(&s_x, &["x.a.test"], ClientCert::Never, 0)], &[], &["x.a.test", "new.test"], b.addr);
        let trusted = [&s_x, &s_new];

        let before = request(&trusted, p, Some("new.test"), "new.test", None).await;
        assert!(before.is_err(), "not named yet, so the default certificate answers: {}", status(&before));

        let store = Arc::new(ReloadableCerts::new(CertStore::new()));
        let cfg = server_config_params(Arc::new(CrtResolver::new(shared.clone(), 1)), ALPN, &TlsParams::default(), None).unwrap();
        assert_eq!(router.push_group(ListenerTls::Fixed(cfg)), 1);
        let lines = vec![line(&s_x, &["x.a.test"], ClientCert::Never, 0), line(&s_new, &["new.test"], ClientCert::Never, 1)];
        shared.replace(CrtList::new(lines, store).unwrap());

        let after = request(&trusted, p, Some("new.test"), "new.test", None).await;
        assert!(status(&after).ends_with("200 OK"), "{}", status(&after));
        assert_eq!(b.seen.borrow().len(), 1, "one request reached the backend");
    });
}

/// The site is `*` and the client asked for no name it knows: its handshake took the default line
/// (no certificate asked). Its `Host` names `m.test`, whose line requires a certificate, and the
/// spelling of the host must not change that: the router reads every spelling as `m.test`.
#[test]
fn every_spelling_of_the_host_is_the_name_the_line_asks_for() {
    rt::block_on(async {
        let (s_x, s_m) = (server(&["x.test"]), server(&["m.test"]));
        let ca = client_of_new_ca();
        let b = backend(|_| ok("secret"));
        let lines = vec![line(&s_x, &["x.test"], ClientCert::Never, 0), line(&s_m, &["m.test"], ClientCert::Required, 1)];
        let groups = [Group { ca_pem: Some(ca.ca_pem.clone()), required: true }];
        let (p, _, _) = proxy(lines, &groups, &["*"], b.addr);
        let trusted = [&s_x, &s_m];
        for host in ["m.test", "M.TEST", "m.test.", "m.test:443", "M.Test.:443"] {
            let r = request(&trusted, p, Some("x.test"), host, None).await;
            assert!(status(&r).ends_with("421 Misdirected Request"), "{host}: {}", status(&r));
        }
        assert!(b.seen.borrow().is_empty(), "nothing reached the backend");
    });
}

/// A name of the listener's own certificates has the listener's own options, not those of the
/// default line; and a client that came for it does not get to a name of that line.
#[test]
fn a_name_of_the_store_has_the_options_of_the_listener() {
    rt::block_on(async {
        let (s_d, s_n) = (server(&["d.test"]), server(&["n.test"]));
        let ca = client_of_new_ca();
        let b = backend(|_| ok("secret"));
        let store = Arc::new(ReloadableCerts::new(CertStore::from_pem(&s_n.cert, &s_n.key).unwrap()));
        let lines = vec![line(&s_d, &["d.test"], ClientCert::Required, 1)];
        let groups = [Group { ca_pem: Some(ca.ca_pem.clone()), required: true }];
        let (p, _, _) = proxy_with_store(lines, &groups, &["d.test", "n.test"], b.addr, store);
        let trusted = [&s_d, &s_n];
        for (host, want) in [("n.test", "200 OK"), ("d.test", "421 Misdirected Request")] {
            let r = request(&trusted, p, Some("n.test"), host, Some(&ca)).await;
            assert!(status(&r).ends_with(want), "{host}: {}", status(&r));
        }
        let of_line = request(&trusted, p, Some("d.test"), "d.test", None).await;
        assert!(of_line.is_err(), "the line wants a certificate: {}", status(&of_line));
    });
}

/// A site with client certificates of its own CA, and a line of another group that takes its name
/// with the certificates of another CA (`verify optional`): the request must not reach the backend
/// with the other CA's certificate, whatever the spelling of the host.
#[test]
fn a_certificate_of_another_ca_does_not_open_a_site_with_client_certificates() {
    rt::block_on(async {
        let (s_a, s_other) = (server(&["a.test"]), server(&["other.test"]));
        let (ca_site, ca_line) = (client_of_new_ca(), client_of_new_ca());
        let b = backend(|_| ok("secret"));
        let store = Arc::new(ReloadableCerts::new(CertStore::new()));
        let lines = vec![line(&s_a, &["a.test"], ClientCert::Optional, 1), line(&s_other, &["other.test"], ClientCert::Never, 0)];
        let groups = [Group { ca_pem: Some(ca_line.ca_pem.clone()), required: false }];
        let site_cfg = uniproxy_tls::server_config_client_auth(Arc::new(CertStore::from_pem(&s_a.cert, &s_a.key).unwrap()), ALPN, ca_site.ca_pem.as_bytes(), true, uniproxy_tls::TLS_1_2_AND_UP).unwrap();
        let sites = format!("  \"a.test\":\n    to: [\"{}\"]\n    client_auth: {{ ca: /unused.pem }}\n", b.addr);
        let (p, _, _) = proxy_sites(lines, &groups, &sites, store, vec![("a.test", site_cfg)]);
        let trusted = [&s_a, &s_other];
        let r = request(&trusted, p, Some("a.test"), "a.test", Some(&ca_line)).await;
        assert!(status(&r).ends_with("421 Misdirected Request"), "another CA's certificate: {}", status(&r));
        let none = request(&trusted, p, Some("a.test"), "a.test", None).await;
        assert!(status(&none).ends_with("421 Misdirected Request"), "no certificate: {}", status(&none));
        // The line's group is the one the name routes to, so the site's own CA is not asked here.
        let own = request(&trusted, p, Some("a.test"), "a.test", Some(&ca_site)).await;
        assert!(own.is_err(), "the line's CA refuses the site's certificate: {}", status(&own));
        assert!(b.seen.borrow().is_empty(), "nothing reached the backend");
    });
}

