//! `tls.certs`: a directory of certificates serves the sites whose names they cover, without
//! ACME. What HAProxy skips in such a directory is skipped; the first file wins for one name; an
//! explicit certificate of a site wins over the pool.

use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use uniproxy_tls::{RootsChoice, client_config};

use crate::support::{api, free_port, start, write_config};

const TOKEN: &str = "0123456789abcdef0123456789abcdef";

/// A self-signed certificate for `names`: (cert PEM, key PEM, cert DER).
fn cert(names: &[&str]) -> (String, String, Vec<u8>) {
    let ck = rcgen::generate_simple_self_signed(names.iter().map(|n| n.to_string()).collect::<Vec<_>>()).unwrap();
    (ck.cert.pem(), ck.signing_key.serialize_pem(), ck.cert.der().to_vec())
}

/// The certificate the proxy shows for `name`, or `None` when the handshake fails.
fn seen(port: u16, name: &str) -> Option<Vec<u8>> {
    let cfg = client_config(RootsChoice::DangerousInsecureSkipVerifyForTestBackends, &[]).unwrap();
    let started = Instant::now();
    loop {
        let attempt = TcpStream::connect(("127.0.0.1", port)).and_then(|mut sock| {
            sock.set_read_timeout(Some(Duration::from_secs(5)))?;
            let sni = ServerName::try_from(name.to_string()).unwrap();
            let mut conn = rustls::ClientConnection::new(Arc::clone(&cfg), sni).unwrap();
            conn.complete_io(&mut sock).map(|_| conn.peer_certificates().and_then(|c| c.first()).map(|c| c.as_ref().to_vec()))
        });
        match attempt {
            Ok(der) => return der,
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                assert!(started.elapsed() < Duration::from_secs(15), "port {port}: {e}");
                std::thread::sleep(Duration::from_millis(20));
            }
            // The server refused the handshake: no certificate for this name.
            Err(_) => return None,
        }
    }
}

fn write(dir: &Path, name: &str, text: &str) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, text).unwrap();
    p
}

#[test]
fn a_certificate_directory_serves_its_names_as_haproxy_would() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("cert-dirs-{}", std::process::id()));
    let certs = dir.join("certs");
    std::fs::create_dir_all(&certs).unwrap();

    let a = cert(&["a.test"]);
    let b = cert(&["b.test"]);
    let wild = cert(&["*.wild.test"]);
    let late = cert(&["a.test"]);
    let dup = cert(&["dup.test"]);
    let explicit = cert(&["dup.test"]);
    let hidden = cert(&["hidden.test"]);

    // The chain and the key in one file.
    write(&certs, "a.pem", &format!("{}{}", a.0, a.1));
    // The key in `<file>.key`.
    write(&certs, "b.pem", &b.0);
    write(&certs, "b.pem.key", &b.1);
    write(&certs, "wild.pem", &format!("{}{}", wild.0, wild.1));
    // Skipped: a dot file, a `.key` file and an `.ocsp` file.
    write(&certs, ".hidden.pem", &format!("{}{}", hidden.0, hidden.1));
    write(&certs, "hidden.pem.ocsp", "junk");
    // A later file for the name of `a.pem`: in name order it comes after it, so `a.pem` wins.
    write(&certs, "z-late.pem", &format!("{}{}", late.0, late.1));
    write(&certs, "dup.pem", &format!("{}{}", dup.0, dup.1));

    let (https, admin, http) = (free_port(), free_port(), free_port());
    let explicit_pem = dir.join("explicit.pem");
    std::fs::write(&explicit_pem, format!("{}{}", explicit.0, explicit.1)).unwrap();
    let text = format!(
        "listen: {{ http: \"127.0.0.1:{http}\", https: \"127.0.0.1:{https}\", admin: \"127.0.0.1:{admin}\" }}\n\
         api: {{ token: {TOKEN} }}\n\
         tls: {{ certs: [\"{}/\"] }}\n\
         sites:\n  a.test:\n    to: [\"127.0.0.1:9\"]\n  b.test:\n    to: [\"127.0.0.1:9\"]\n  w.wild.test:\n    to: [\"127.0.0.1:9\"]\n\
         \x20 dup.test:\n    to: [\"127.0.0.1:9\"]\n    tls: {{ cert: \"{}\", key: \"{}\" }}\n",
        certs.display(),
        explicit_pem.display(),
        explicit_pem.display(),
    );
    let _running = start(&write_config("cert-dirs", &text));

    // Sites whose names the pool covers are served over HTTPS with no ACME.
    assert_eq!(seen(https, "a.test"), Some(a.2.clone()), "the first file of two for a.test");
    assert_eq!(seen(https, "b.test"), Some(b.2.clone()), "the key in <file>.key");
    assert_eq!(seen(https, "w.wild.test"), Some(wild.2.clone()), "a wildcard certificate one label up");
    // The explicit certificate of the site wins over the pool.
    assert_eq!(seen(https, "dup.test"), Some(explicit.2.clone()));
    // What HAProxy skips is not served.
    assert_eq!(seen(https, "hidden.test"), None);

    // The pool is in the runtime API like any other file.
    let listing = api(admin, TOKEN, "show ssl cert");
    let file = |n: &str| certs.join(n).display().to_string();
    assert!(listing.contains(&file("a.pem")) && listing.contains(&file("z-late.pem")), "{listing}");
    assert!(!listing.contains(".hidden.pem") && !listing.contains(".ocsp"), "{listing}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_empty_certificate_directory_stops_the_start() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("cert-empty-{}", std::process::id()));
    let certs = dir.join("certs");
    std::fs::create_dir_all(&certs).unwrap();
    let (http, https, admin) = (free_port(), free_port(), free_port());
    let text = format!(
        "listen: {{ http: \"127.0.0.1:{http}\", https: \"127.0.0.1:{https}\", admin: \"127.0.0.1:{admin}\" }}\n\
         tls: {{ certs: [\"{}/\"] }}\n\
         sites:\n  a.test:\n    to: [\"127.0.0.1:9\"]\n    tls: auto\n",
        certs.display()
    );
    let path = write_config("cert-empty", &text);
    let mut child = std::process::Command::new(crate::support::BIN).arg("-c").arg(&path).args(["--threads", "1"]).spawn().unwrap();
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if started.elapsed() > Duration::from_secs(15) {
            let _ = child.kill();
            panic!("the process started with an empty certificate directory");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(!status.success());
    let _ = std::fs::remove_dir_all(&dir);
}

/// `crt bundle.pem` with no such file: the certificates `bundle.pem.rsa` and `bundle.pem.ecdsa` are
/// the bundle, and each is served for its name (HAProxy `ssl-load-extra-files bundle`).
#[test]
fn a_missing_file_names_a_bundle_of_its_key_types() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("cert-bundle-{}", std::process::id()));
    let certs = dir.join("certs");
    std::fs::create_dir_all(&certs).unwrap();
    let rsa = cert(&["bundle.test"]);
    let ecdsa = cert(&["bundle.test"]);
    write(&certs, "bundle.pem.rsa", &format!("{}{}", rsa.0, rsa.1));
    write(&certs, "bundle.pem.ecdsa", &format!("{}{}", ecdsa.0, ecdsa.1));

    let (https, admin, http) = (free_port(), free_port(), free_port());
    let text = format!(
        "listen: {{ http: \"127.0.0.1:{http}\", https: \"127.0.0.1:{https}\", admin: \"127.0.0.1:{admin}\" }}\n\
         api: {{ token: {TOKEN} }}\n\
         tls: {{ certs: [\"{}\"] }}\n\
         sites:\n  bundle.test:\n    to: [\"127.0.0.1:9\"]\n",
        certs.join("bundle.pem").display(),
    );
    let _running = start(&write_config("cert-bundle", &text));

    let got = seen(https, "bundle.test");
    assert!(got == Some(rsa.2.clone()) || got == Some(ecdsa.2.clone()), "the bundle must serve one of its certificates");
    let listing = api(admin, TOKEN, "show ssl cert");
    assert!(listing.contains("bundle.pem.rsa") && listing.contains("bundle.pem.ecdsa"), "{listing}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// `key_del_ext`: the key of `site.crt` is `site.key` (HAProxy `ssl-load-extra-del-ext`), and the
/// certificate is served with it.
#[test]
fn key_del_ext_finds_the_key_without_the_certificate_extension() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("cert-del-ext-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let site = cert(&["ext.test"]);
    write(&dir, "site.crt", &site.0);
    write(&dir, "site.key", &site.1);

    let (https, admin, http) = (free_port(), free_port(), free_port());
    let text = format!(
        "listen: {{ http: \"127.0.0.1:{http}\", https: \"127.0.0.1:{https}\", admin: \"127.0.0.1:{admin}\" }}\n\
         api: {{ token: {TOKEN} }}\n\
         tls: {{ certs: [\"{}\"], key_del_ext: true }}\n\
         sites:\n  ext.test:\n    to: [\"127.0.0.1:9\"]\n",
        dir.join("site.crt").display(),
    );
    let _running = start(&write_config("cert-del-ext", &text));
    assert_eq!(seen(https, "ext.test"), Some(site.2.clone()));
    let _ = std::fs::remove_dir_all(&dir);
}

/// `tls.issuers`: who has a certificate without a chain is shown with the chain of the one that signed
/// it. A certificate of somebody else stays alone, and a file without a certificate ends the start.
#[test]
fn a_certificate_alone_is_shown_with_the_chain_of_its_issuer() {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("cert-issuers-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("chains")).unwrap();
    let ca_key = KeyPair::generate().unwrap();
    let mut ca = CertificateParams::new(Vec::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.distinguished_name.push(rcgen::DnType::CommonName, "the authority");
    let (above, own) = (cert(&["above.test"]), ca.self_signed(&ca_key).unwrap());
    write(&dir.join("chains"), "ca.pem", &format!("{}{}", own.pem(), above.0));
    let key = KeyPair::generate().unwrap();
    let signed = CertificateParams::new(vec!["chain.test".to_string()]).unwrap().signed_by(&key, &Issuer::new(ca, ca_key)).unwrap();
    write(&dir, "chain.pem", &format!("{}{}", signed.pem(), key.serialize_pem()));
    let other = cert(&["other.test"]);
    write(&dir, "other.pem", &format!("{}{}", other.0, other.1));

    let (https, http) = (free_port(), free_port());
    let text = format!(
        "listen: {{ http: \"127.0.0.1:{http}\", https: \"127.0.0.1:{https}\" }}\n\
         tls: {{ certs: [chain.pem, other.pem], issuers: chains }}\n\
         sites:\n  chain.test:\n    to: [\"127.0.0.1:9\"]\n  other.test:\n    to: [\"127.0.0.1:9\"]\n"
    );
    let config = write(&dir, "uniproxy.yaml", &text);
    let running = start(&config);
    assert_eq!(seen(https, "chain.test"), Some(signed.der().to_vec()));
    let shown = |name: &str| {
        let cfg = client_config(RootsChoice::DangerousInsecureSkipVerifyForTestBackends, &[]).unwrap();
        let mut sock = TcpStream::connect(("127.0.0.1", https)).unwrap();
        let mut conn = rustls::ClientConnection::new(cfg, ServerName::try_from(name.to_string()).unwrap()).unwrap();
        conn.complete_io(&mut sock).unwrap();
        conn.peer_certificates().unwrap().iter().map(|c| c.to_vec()).collect::<Vec<_>>()
    };
    assert_eq!(shown("chain.test"), [signed.der().to_vec(), own.der().to_vec(), above.2]);
    assert_eq!(shown("other.test"), [other.2]);
    drop(running);
    write(&dir.join("chains"), "broken.pem", "no certificate");
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_uniproxy")).arg("-c").arg(&config).arg("--check").output().unwrap();
    assert!(!out.status.success() && String::from_utf8_lossy(&out.stderr).contains("tls.issuers: "), "{out:?}");
    let _ = std::fs::remove_dir_all(&dir);
}
