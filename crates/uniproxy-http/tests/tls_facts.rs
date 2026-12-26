//! The TLS facts of 7.3.4 in HTTP rules, over real TLS: the client's hello and chain, the name
//! of the certificate shown, and the backend's certificate and SNI. Every expected value is
//! made here (rcgen, or the suites the client was given), not read back from the proxy.

use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::Arc;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use uniproxy_buf::Buf;
use uniproxy_config::model::Address;
use uniproxy_http::{HttpOptions, HttpService, TlsConfigs, Worker, serve_https};
use uniproxy_rt::{self as rt, TcpListener, TcpStream};
use uniproxy_tls::{ListenerCerts, ServedCerts, TlsClientStream, TlsStream, server_config_client_auth, server_config_with};

/// Client identity: a root, an intermediate and a leaf, so the client sends two certificates, and between them one that
/// no trusted CA has signed.
struct Chain {
    root_pem: String,
    /// It has the name of the intermediate, and names a root of its own.
    stranger_der: Vec<u8>,
    mid_der: Vec<u8>,
    leaf_der: Vec<u8>,
    leaf_key: PrivateKeyDer<'static>,
}

fn chain() -> Chain {
    use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair};
    let named = |cn: &str| {
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, cn);
        dn
    };
    let root_key = KeyPair::generate().unwrap();
    let mut root = CertificateParams::new(Vec::<String>::new()).unwrap();
    root.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    root.distinguished_name = named("Test Root");
    let root_cert = root.clone().self_signed(&root_key).unwrap();
    let root_issuer = rcgen::Issuer::new(root, &root_key);
    let mid_key = KeyPair::generate().unwrap();
    let mut mid = CertificateParams::new(Vec::<String>::new()).unwrap();
    mid.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    mid.distinguished_name = named("Test Intermediate");
    let mid_cert = mid.clone().signed_by(&mid_key, &root_issuer).unwrap();
    let mid_issuer = rcgen::Issuer::new(mid, &mid_key);
    let leaf_key = KeyPair::generate().unwrap();
    let mut leaf = CertificateParams::new(Vec::<String>::new()).unwrap();
    leaf.distinguished_name = named("alice");
    let leaf_cert = leaf.signed_by(&leaf_key, &mid_issuer).unwrap();
    let mut other_root = CertificateParams::new(Vec::<String>::new()).unwrap();
    other_root.distinguished_name = named("Another Root");
    let mut stranger = CertificateParams::new(Vec::<String>::new()).unwrap();
    stranger.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    stranger.distinguished_name = named("Test Intermediate");
    let other_key = KeyPair::generate().unwrap();
    let stranger_cert = stranger.signed_by(&KeyPair::generate().unwrap(), &rcgen::Issuer::new(other_root, &other_key)).unwrap();
    Chain {
        root_pem: root_cert.pem(),
        stranger_der: stranger_cert.der().to_vec(),
        mid_der: mid_cert.der().to_vec(),
        leaf_der: leaf_cert.der().to_vec(),
        leaf_key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A TLS backend with a certificate named `backend.internal`; it answers every request with 200.
/// Returns its address and its certificate (DER) and PEM.
fn tls_backend() -> (SocketAddr, Vec<u8>, String) {
    use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair};
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec!["backend.internal".to_string()]).unwrap();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "backend.internal");
    params.distinguished_name = dn;
    let cert = params.self_signed(&key).unwrap();
    let mut store = uniproxy_tls::CertStore::new();
    store.add_pem(cert.pem().as_bytes(), key.serialize_pem().as_bytes()).unwrap();
    let tls = uniproxy_tls::server_config(Arc::new(store), &[b"http/1.1"]).unwrap();
    let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = l.local_addr().unwrap();
    rt::spawn(async move {
        loop {
            let Ok((tcp, _)) = l.accept().await else { return };
            let tls = tls.clone();
            rt::spawn(async move {
                let Ok(s) = TlsStream::accept(tcp, tls, std::time::Duration::from_secs(5)).await else { return };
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
                        let resp = "HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n";
                        if s.send_all(Buf::from_vec(resp.as_bytes().to_vec())).await.0.is_err() {
                            return;
                        }
                    }
                }
            });
        }
    });
    (addr, cert.der().to_vec(), cert.pem())
}

/// The proxy: `m.test` asks for a client certificate, backed by the TLS backend. Its response rules
/// write the facts into headers of the answer (they see the request's TLS facts too). The shown certificate is named `certs/site.pem`.
fn proxy(backend: SocketAddr, ca_file: &str, ca_pem: &str, shown: &str) -> (SocketAddr, Vec<u8>) {
    let yaml = format!(
        "sites:\n  m.test:\n    to: [\"https://{backend}\"]\n    backend_tls: {{ ca: \"{ca_file}\", sni: backend.internal }}\n    health: off\n    http_response:\n      - \"set-header X-Chain %[ssl_c_chain_der,hex]\"\n      - \"set-header X-R-Dn %[ssl_c_r_dn(CN)]\"\n      - \"set-header X-Hello %[ssl_fc_cipherlist_hex]\"\n      - \"set-header X-Suites %[ssl_fc_cipherlist_str]\"\n      - \"set-header X-Version %[ssl_fc_protocol_hello_id]\"\n      - \"set-header X-Crt %[ssl_fc_crtname]\"\n      - \"set-header X-S-Der %[ssl_s_der,hex]\"\n      - \"set-header X-S-Cn %[ssl_s_s_dn(CN)]\"\n      - \"set-header X-Bc-Sni %[ssl_bc_sni]\"\n"
    );
    let cfg = uniproxy_config::from_yaml(&yaml, "t.yaml").unwrap();
    let svc = HttpService::build(&cfg, HttpOptions::default(), |a| match a {
        Address::Ip(sa) => Ok(*sa),
        o => Err(format!("{o:?}")),
    })
    .unwrap();
    // The shown certificate is one of the configuration's files, so that it has a name.
    let served: Arc<ServedCerts> = Arc::new(ServedCerts::default());
    let listener: ListenerCerts = served.listener();
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["m.test".to_string()]).unwrap().self_signed(&key).unwrap();
    assert!(listener.add(shown, cert.pem().as_bytes(), key.serialize_pem().as_bytes(), &[]).unwrap().is_empty());
    listener.publish();
    let alpn: &[&[u8]] = &[b"http/1.1"];
    let versions = uniproxy_tls::TLS_1_2_AND_UP;
    let mut tls = TlsConfigs::new(server_config_with(listener.resolver(), alpn, versions).unwrap());
    tls.add("m.test", server_config_client_auth(listener.resolver(), alpn, ca_pem.as_bytes(), true, versions).unwrap());
    let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = l.local_addr().unwrap();
    rt::spawn(serve_https(uniproxy_rt::LocalAccept::Own(l), Rc::new(Worker::new(Arc::new(svc), 0, None)), Arc::new(tls)));
    (addr, cert.der().to_vec())
}

/// One request with a client identity; the answer as text (lower-cased headers).
async fn request(addr: SocketAddr, chain: &Chain, server_der: &[u8], suites: Vec<rustls::SupportedCipherSuite>) -> String {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(server_der.to_vec())).unwrap();
    let provider = rustls::crypto::ring::default_provider();
    let provider = rustls::crypto::CryptoProvider { cipher_suites: suites, ..provider };
    let b = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .unwrap()
        .with_root_certificates(roots);
    let certs = [&chain.leaf_der, &chain.stranger_der, &chain.mid_der].map(|der| CertificateDer::from(der.clone())).to_vec();
    let mut cfg = b.with_client_auth_cert(certs, chain.leaf_key.clone_key()).unwrap();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tcp = TcpStream::connect(addr).await.unwrap();
    let c = TlsClientStream::connect(tcp, ServerName::try_from("m.test".to_string()).unwrap(), Arc::new(cfg)).await.unwrap();
    let req = "GET / HTTP/1.1\r\nHost: m.test\r\nConnection: close\r\n\r\n";
    c.send_all(Buf::from_vec(req.as_bytes().to_vec())).await.0.unwrap();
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
            _ => break,
        }
    }
    String::from_utf8_lossy(&out).to_lowercase()
}

fn header<'a>(answer: &'a str, name: &str) -> Option<&'a str> {
    answer.lines().find_map(|l| l.strip_prefix(&format!("{name}: ")).map(str::trim))
}

#[test]
fn the_rules_see_the_hello_the_chain_the_shown_certificate_and_the_backend() {
    rt::block_on(async {
        let chain = chain();
        let (backend, backend_der, backend_pem) = tls_backend();
        let dir = std::env::temp_dir().join(format!("uniproxy-tls-facts-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ca_file = dir.join("backend-ca.pem");
        std::fs::write(&ca_file, &backend_pem).unwrap();
        let (addr, server_der) = proxy(backend, &ca_file.to_string_lossy(), &chain.root_pem, "certs/site.pem");
        let suites = vec![rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256, rustls::crypto::ring::cipher_suite::TLS13_AES_256_GCM_SHA384];
        let answer = request(addr, &chain, &server_der, suites).await;
        let _ = std::fs::remove_dir_all(&dir);
        assert!(answer.starts_with("http/1.1 200"), "{answer}");
        // The hello as the client sent it: the two suites it was given, in its order.
        assert_eq!(header(&answer, "x-hello"), Some("13011302"), "{answer}");
        assert_eq!(header(&answer, "x-suites"), Some("tls_aes_128_gcm_sha256,tls_aes_256_gcm_sha384"), "{answer}");
        assert_eq!(header(&answer, "x-version"), Some("771"), "TLS 1.2 in the hello, as TLS 1.3 clients send");
        // The client's chain: its leaf and its intermediate. What it has sent beside them is not on the way to the root.
        let way = format!("{}{}", hex(&chain.leaf_der), hex(&chain.mid_der));
        assert_eq!(header(&answer, "x-r-dn"), Some("test root"), "root CA of the verified chain");
        assert_eq!(header(&answer, "x-chain"), Some(way.as_str()), "the verified chain");
        // The name of the certificate shown, as the configuration names it.
        assert_eq!(header(&answer, "x-crt"), Some("certs/site.pem"));
        // The backend's certificate and the SNI sent to it.
        assert_eq!(header(&answer, "x-s-der"), Some(hex(&backend_der).as_str()), "backend certificate");
        assert_eq!(header(&answer, "x-s-cn"), Some("backend.internal"));
        assert_eq!(header(&answer, "x-bc-sni"), Some("backend.internal"));
    });
}
