//! crt-list lines on the HTTPS listener, from outside: an imported `crt-list` (the site is `*`), a site
//! with client certificates whose certificate is only in a line, and `strict-sni` with such a site.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};

use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};

use crate::support::tls::{Pems, handshake, leaf, seen, talk};
use crate::support::{BIN, free_port, start};

/// Answers every request with `ok`, and closes.
fn backend() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            std::thread::spawn(move || {
                let mut head = Vec::new();
                let mut buf = [0u8; 1024];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut buf) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => head.extend_from_slice(&buf[..n]),
                    }
                }
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok");
            });
        }
    });
    port
}

fn dir(name: &str, files: &[(&str, &str)]) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    for (file, text) in files {
        std::fs::write(dir.join(file), text).unwrap();
    }
    dir
}

/// Writes `yaml` as the configuration of `dir` and starts the proxy with it.
fn run(dir: &Path, yaml: &str) -> crate::support::Proc {
    let path = dir.join("uniproxy.yaml");
    std::fs::write(&path, yaml).unwrap();
    start(&path)
}

/// Whether a request over TLS, with the name `sni` and the client certificate `own`, is answered. In
/// TLS 1.3 the server checks a client certificate after the handshake, so a handshake that succeeds
/// is not enough.
fn answers(port: u16, sni: &str, own: Option<&Pems>) -> bool {
    let Some(tls) = handshake(port, sni, &[], own) else { return false };
    talk(tls, &format!("GET / HTTP/1.1\r\nHost: {sni}\r\nConnection: close\r\n\r\n")).starts_with("HTTP/1.1 200")
}

/// The response to a request for `host` over TLS with the name `sni`, if the handshake succeeds.
fn get(port: u16, sni: &str, host: &str) -> Option<String> {
    let tls = handshake(port, sni, &[], None)?;
    Some(talk(tls, &format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n")))
}

/// An imported `crt-list`: the frontend is served as the site `*`, and the names of its lines get
/// their certificates over HTTPS.
#[test]
fn an_imported_crt_list_serves_its_names_over_https() {
    let [one, default] = [leaf(&["one.test"]), leaf(&["default.test"])];
    let d = dir("crt-lists-import", &[("one.pem", &one.both()), ("default.pem", &default.both()), ("web.list", "one.pem one.test\ndefault.pem *\n")]);
    let (port, back) = (free_port(), backend());
    let haproxy = format!(
        "global\n    nbthread 2\nfrontend f\n    bind 127.0.0.1:{port} ssl crt-list web.list\n    mode http\n    default_backend app\nbackend app\n    mode http\n    http-response set-header x-shown %[ssl_fc_crtname],%[ssl_f_der,hex]\n    server s1 127.0.0.1:{back}\n"
    );
    let converted = uniproxy_import::convert(&haproxy, "haproxy.cfg", Some(&d));
    let yaml = converted.yaml.unwrap_or_else(|| panic!("the import gives a configuration: {:#?}", converted.diagnostics));
    let _running = run(&d, &yaml);
    assert_eq!(seen(port, "one.test"), Some(one.der.clone()), "the line's certificate");
    assert_eq!(seen(port, "unknown.test"), Some(default.der.clone()), "the default line");
    let answer = get(port, "one.test", "one.test").expect("a handshake");
    let der: String = one.der.iter().map(|b| format!("{b:02X}")).collect();
    assert!(answer.starts_with("HTTP/1.1 200") && answer.contains(&format!("x-shown: one.pem,{der}\r\n")), "the rules know the certificate: {answer}");
    let _ = std::fs::remove_dir_all(d);
}

/// A site with client certificates whose certificate is only in a crt-list line: the site's own
/// configuration resolves it, and a client without a certificate is still refused.
#[test]
fn a_site_with_client_certificates_gets_the_certificate_of_its_line() {
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = CertifiedIssuer::self_signed(ca, KeyPair::generate().unwrap()).unwrap();
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec!["ann.test".to_string()]).unwrap();
    params.distinguished_name.push(rcgen::DnType::CommonName, "ann");
    let cert = params.signed_by(&key, &ca).unwrap();
    let ann = Pems { cert: cert.pem(), key: key.serialize_pem(), der: cert.der().to_vec() };
    let secure = leaf(&["secure.test"]);
    let d = dir("crt-lists-site", &[("secure.pem", &secure.both()), ("ca.pem", &ca.pem()), ("web.list", "secure.pem secure.test\n")]);
    let (port, back) = (free_port(), backend());
    let yaml = format!(
        "sites:\n  \"secure.test\":\n    to: [\"127.0.0.1:{back}\"]\n    client_auth: {{ ca: ca.pem, verify: required }}\n\
         tls: {{ crt_lists: [web.list] }}\n\
         listen: {{ http: off, https: \"127.0.0.1:{port}\" }}\n"
    );
    let _running = run(&d, &yaml);
    assert!(!answers(port, "secure.test", None), "no client certificate: no answer");
    assert!(answers(port, "secure.test", Some(&ann)), "with the CA's certificate");
    let tls = handshake(port, "secure.test", &[], Some(&ann)).expect("the handshake");
    assert_eq!(tls.conn.peer_certificates().and_then(|c| c.first()).map(|c| c.to_vec()), Some(secure.der.clone()));
    let _ = std::fs::remove_dir_all(d);
}

/// `strict_sni` with a site `*` that asks for client certificates: an unknown name gets no certificate
/// (the default one is not used), so the handshake is refused.
#[test]
fn strict_sni_refuses_an_unknown_name_for_a_site_with_client_certificates() {
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = CertifiedIssuer::self_signed(ca, KeyPair::generate().unwrap()).unwrap();
    let rest = leaf(&["rest.test"]);
    let one = leaf(&["one.test"]);
    let d = dir("crt-lists-strict-site", &[("rest.pem", &rest.both()), ("one.pem", &one.both()), ("ca.pem", &ca.pem()), ("web.list", "one.pem one.test\n")]);
    let (port, back) = (free_port(), backend());
    let yaml = format!(
        "sites:\n  \"*\":\n    to: [\"127.0.0.1:{back}\"]\n    client_auth: {{ ca: ca.pem, verify: optional }}\n\
         tls: {{ certs: [rest.pem], crt_lists: [web.list], strict_sni: true }}\n\
         listen: {{ http: \"127.0.0.1:{}\", https: \"127.0.0.1:{port}\" }}\n",
        free_port()
    );
    let _running = run(&d, &yaml);
    assert_eq!(seen(port, "one.test"), Some(one.der.clone()), "a known name is served");
    assert!(!answers(port, "unknown.test", None), "strict: no default certificate for an unknown name");
    assert!(answers(port, "one.test", None), "a known name is answered");
    let _ = std::fs::remove_dir_all(d);
}

/// With HTTPS alone nothing can be issued and nothing answers over HTTP: a site whose name no
/// certificate has is found before the start, by its name.
#[test]
fn without_http_every_site_needs_a_certificate_with_its_name() {
    let one = leaf(&["one.test"]);
    let d = dir("crt-lists-no-http", &[("one.pem", &one.both()), ("web.list", "one.pem one.test\n")]);
    let check = |sites: &[&str]| {
        let sites: String = sites.iter().map(|s| format!("  {s}: {{ to: [\"127.0.0.1:9\"] }}\n")).collect();
        std::fs::write(d.join("uniproxy.yaml"), format!("sites:\n{sites}tls: {{ crt_lists: [web.list] }}\nlisten: {{ http: off, https: \"127.0.0.1:8443\" }}\n")).unwrap();
        let out = std::process::Command::new(BIN).arg("-c").arg(d.join("uniproxy.yaml")).arg("--check").output().unwrap();
        (out.status.success(), String::from_utf8_lossy(&out.stderr).into_owned())
    };
    let (ok, said) = check(&["one.test"]);
    assert!(ok, "{said}");
    let (ok, said) = check(&["one.test", "two.example.com"]);
    assert!(!ok && said.contains("site two.example.com: no certificate"), "{said}");
    let _ = std::fs::remove_dir_all(d);
}
