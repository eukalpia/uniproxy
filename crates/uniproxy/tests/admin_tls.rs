//! The admin endpoint over TLS: a command works over TLS with a client certificate that the CA
//! signed; plain HTTP to the TLS port, a missing client certificate and a foreign one are refused.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};

use crate::support::{free_port, write_config, Proc, BIN};

const TOKEN: &str = "0123456789abcdef0123456789abcdef";

/// A TCP listener, so that the configuration has something to serve (the endpoint alone is not
/// enough). It forwards to a port that nothing listens on: it is never used.
fn tcp_listener() -> String {
    format!("tcp:\n  - {{listen: \"127.0.0.1:{}\", to: \"127.0.0.1:9\", health: off}}\n", free_port())
}

/// A CA that signs the test certificates.
struct Ca {
    pem: String,
    issuer: CertifiedIssuer<'static, KeyPair>,
}

fn ca(name: &str) -> Ca {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec![name.to_string()]).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let issuer = CertifiedIssuer::self_signed(params, key).unwrap();
    Ca { pem: issuer.pem(), issuer }
}

/// A certificate for `name` signed by `ca`: (cert PEM, key PEM).
fn leaf(ca: &Ca, name: &str) -> (String, String) {
    let key = KeyPair::generate().unwrap();
    let cert = CertificateParams::new(vec![name.to_string()]).unwrap().signed_by(&key, &ca.issuer).unwrap();
    (cert.pem(), key.serialize_pem())
}

/// Everything the test needs on disk, and the config that uses it.
struct Setup {
    dir: PathBuf,
    ca: Ca,
    client: (String, String),
    foreign: (String, String),
    server_pem: PathBuf,
    server_key: PathBuf,
    client_ca: PathBuf,
}

fn setup(tag: &str) -> Setup {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("admin-tls-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let ca = ca("admin test CA");
    let other = self::ca("another CA");
    let server = leaf(&ca, "localhost");
    let client = leaf(&ca, "operator");
    let foreign = leaf(&other, "intruder");
    let (server_pem, server_key, client_ca) = (dir.join("admin.pem"), dir.join("admin.key"), dir.join("clients.pem"));
    std::fs::write(&server_pem, &server.0).unwrap();
    std::fs::write(&server_key, &server.1).unwrap();
    std::fs::write(&client_ca, &ca.pem).unwrap();
    Setup { dir, ca, client, foreign, server_pem, server_key, client_ca }
}

fn config(s: &Setup, port: u16, extra_tls: &str) -> PathBuf {
    let text = format!(
        "listen:\n  admin:\n    address: \"127.0.0.1:{port}\"\n    tls: {{ cert: \"{}\", key: \"{}\" }}\n{extra_tls}\
         api: {{ token: {TOKEN} }}\n{}",
        s.server_pem.display(),
        s.server_key.display(),
        tcp_listener(),
    );
    write_config(&format!("admin-tls-{port}"), &text)
}

fn client_config(ca_pem: &str, identity: Option<&(String, String)>) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
        roots.add(c.unwrap()).unwrap();
    }
    let builder = rustls::ClientConfig::builder().with_root_certificates(roots);
    let cfg = match identity {
        Some((cert, key)) => {
            let chain: Vec<_> = CertificateDer::pem_slice_iter(cert.as_bytes()).map(Result::unwrap).collect();
            let key = PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap();
            builder.with_client_auth_cert(chain, key).unwrap()
        }
        None => builder.with_no_client_auth(),
    };
    Arc::new(cfg)
}

/// What the endpoint answers over TLS. `Err` or a text without a status line: refused.
fn over_tls(port: u16, cfg: Arc<rustls::ClientConfig>, command: &str) -> String {
    let started = Instant::now();
    loop {
        let attempt = TcpStream::connect(("127.0.0.1", port)).map(|mut sock| {
            sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut conn = rustls::ClientConnection::new(Arc::clone(&cfg), ServerName::try_from("localhost").unwrap()).unwrap();
            let mut tls = rustls::Stream::new(&mut conn, &mut sock);
            let request = format!(
                "POST /api HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {TOKEN}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{command}",
                command.len()
            );
            let _ = tls.write_all(request.as_bytes());
            let mut said = Vec::new();
            // The endpoint closes without close_notify; what came before that is the answer.
            let _ = tls.read_to_end(&mut said);
            String::from_utf8_lossy(&said).into_owned()
        });
        match attempt {
            Ok(text) => return text,
            Err(e) => {
                assert!(started.elapsed() < Duration::from_secs(15), "port {port}: {e}");
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }
}

/// The body of an answer with status 200, `None` for anything else.
fn body_of_ok(answer: &str) -> Option<&str> {
    let (head, body) = answer.split_once("\r\n\r\n")?;
    head.starts_with("HTTP/1.1 200").then_some(body)
}

/// What plain HTTP to the TLS port gets: nothing but a closed connection.
fn plain_http(port: u16) -> String {
    let mut sock = TcpStream::connect(("127.0.0.1", port)).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let request = format!("POST /api HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {TOKEN}\r\nContent-Length: 9\r\n\r\nshow info");
    let _ = sock.write_all(request.as_bytes());
    let mut said = Vec::new();
    let _ = sock.read_to_end(&mut said);
    String::from_utf8_lossy(&said).into_owned()
}

#[test]
fn the_admin_endpoint_speaks_tls_and_requires_the_client_certificate() {
    let s = setup("required");
    let port = free_port();
    // `client_auth` belongs to the admin object, next to `tls`.
    let extra = format!("    client_auth: {{ ca: \"{}\", verify: required }}\n", s.client_ca.display());
    let path = config(&s, port, &extra);
    let _proc = Proc(std::process::Command::new(BIN).arg("-c").arg(&path).args(["--threads", "1"]).spawn().unwrap());

    let trusted = client_config(&s.ca.pem, Some(&s.client));
    let info = over_tls(port, trusted, "show info");
    let body = body_of_ok(&info).unwrap_or_else(|| panic!("no answer over TLS: {info:?}"));
    assert!(body.contains("Name: UniProxy"), "{body}");

    let plain = plain_http(port);
    assert!(!plain.contains("HTTP/1.1"), "plain HTTP must get no answer: {plain:?}");

    let anonymous = over_tls(port, client_config(&s.ca.pem, None), "show info");
    assert!(body_of_ok(&anonymous).is_none(), "no client certificate is refused: {anonymous:?}");

    let foreign = over_tls(port, client_config(&s.ca.pem, Some(&s.foreign)), "show info");
    assert!(body_of_ok(&foreign).is_none(), "a foreign client certificate is refused: {foreign:?}");

    let _ = std::fs::remove_dir_all(&s.dir);
}

#[test]
fn a_broken_admin_certificate_stops_the_start() {
    let s = setup("broken");
    let port = free_port();
    let text = format!(
        "listen:\n  admin:\n    address: \"127.0.0.1:{port}\"\n    tls: {{ cert: \"{}\", key: \"{}\" }}\n{}",
        s.dir.join("missing.pem").display(),
        s.server_key.display(),
        tcp_listener(),
    );
    let path = write_config(&format!("admin-tls-broken-{port}"), &text);
    let mut child = std::process::Command::new(BIN).arg("-c").arg(&path).args(["--threads", "1"]).spawn().unwrap();
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if started.elapsed() > Duration::from_secs(15) {
            let _ = child.kill();
            panic!("the process did not stop on a missing admin certificate");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(!status.success());
    let _ = std::fs::remove_dir_all(&s.dir);
}
