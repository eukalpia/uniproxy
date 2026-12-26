//! `do-ocsp-request`: a client shows its certificate, a responder says whether it is revoked, and the
//! rules decide. Everything is real: the client, the responder and the program between them.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, CustomExtension, DnType, IsCa, KeyPair, SigningKey};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};

use crate::support::{connect, free_port, start, write_config};

const CA_NAME: &str = "clients.test";

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let len = content.len();
    let head = match len {
        0..=127 => vec![tag, len as u8],
        128..=255 => vec![tag, 0x81, len as u8],
        _ => vec![tag, 0x82, (len >> 8) as u8, len as u8],
    };
    [head, content.to_vec()].concat()
}

/// Keeps the certificate revoked or good, and signs what it says about it.
struct Responder {
    port: u16,
    asked: Arc<AtomicUsize>,
}

/// The answer to `request`: about the certificate that it names, signed by the CA.
fn answer(request: &[u8], key: &KeyPair, revoked: bool) -> Vec<u8> {
    // Four sequences around the CertID, each with a length of one byte.
    let cert_id = &request[8..];
    let time = |t: &[u8]| tlv(0x18, t);
    let status = if revoked { tlv(0xa1, &time(b"20250101000000Z")) } else { tlv(0x80, &[]) };
    let single = [cert_id.to_vec(), status, time(b"20260501000000Z"), tlv(0xa0, &time(b"20990501000000Z"))].concat();
    let name = tlv(0x30, &tlv(0x31, &tlv(0x30, &[tlv(6, &[0x55, 4, 3]), tlv(0x0c, CA_NAME.as_bytes())].concat())));
    let tbs = tlv(0x30, &[tlv(0xa1, &name), time(b"20260501000000Z"), tlv(0x30, &tlv(0x30, &single))].concat());
    let signature = [&[0][..], &key.sign(&tbs).unwrap()].concat();
    let ecdsa_sha256 = tlv(0x30, &tlv(6, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 2]));
    let basic = tlv(0x30, &[tbs, ecdsa_sha256, tlv(3, &signature)].concat());
    let of_kind = tlv(0x30, &[tlv(6, &[0x2b, 6, 1, 5, 5, 7, 0x30, 1, 1]), tlv(4, &basic)].concat());
    tlv(0x30, &[tlv(0x0a, &[0]), tlv(0xa0, &of_kind)].concat())
}

fn responder(key: KeyPair, revoked: bool) -> Responder {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let asked = Arc::new(AtomicUsize::new(0));
    let count = asked.clone();
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut conn) = conn else { continue };
            let (mut head, mut byte) = (Vec::new(), [0u8; 1]);
            while !head.ends_with(b"\r\n\r\n") && matches!(conn.read(&mut byte), Ok(1)) {
                head.push(byte[0]);
            }
            let text = String::from_utf8_lossy(&head).to_ascii_lowercase();
            let Some(len) = text.lines().find_map(|l| l.strip_prefix("content-length:")?.trim().parse().ok()) else { continue };
            let mut request = vec![0; len];
            conn.read_exact(&mut request).unwrap();
            count.fetch_add(1, Ordering::SeqCst);
            let body = answer(&request, &key, revoked);
            let _ = conn.write_all(format!("HTTP/1.0 200 OK\r\nContent-Type: application/ocsp-response\r\nContent-Length: {}\r\n\r\n", body.len()).as_bytes());
            let _ = conn.write_all(&body);
        }
    });
    Responder { port, asked }
}

/// The CA of the clients, the certificate and the key of one, and the responder that it names.
struct Clients {
    ca_pem: String,
    cert: String,
    key: String,
    responder: Responder,
}

fn clients(revoked: bool) -> Clients {
    let key = KeyPair::generate().unwrap();
    let for_responder = KeyPair::from_pem(&key.serialize_pem()).unwrap();
    let mut params = CertificateParams::new(vec![CA_NAME.to_string()]).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.distinguished_name = rcgen::DistinguishedName::new();
    params.distinguished_name.push(DnType::CommonName, CA_NAME);
    let ca = CertifiedIssuer::self_signed(params, key).unwrap();
    let responder = responder(for_responder, revoked);
    let url = format!("http://127.0.0.1:{}/", responder.port);
    let access = tlv(0x30, &tlv(0x30, &[tlv(6, &[0x2b, 6, 1, 5, 5, 7, 0x30, 1]), tlv(0x86, url.as_bytes())].concat()));
    let mut params = CertificateParams::new(vec!["somebody.test".to_string()]).unwrap();
    params.custom_extensions.push(CustomExtension::from_oid_content(&[1, 3, 6, 1, 5, 5, 7, 1, 1], access));
    let key = KeyPair::generate().unwrap();
    let cert = params.signed_by(&key, &ca).unwrap();
    Clients { ca_pem: ca.pem(), cert: cert.pem(), key: key.serialize_pem(), responder }
}

/// Files of the program: its own certificate for `a.test`, and the CA of the clients.
fn files(tag: &str, clients: &Clients) -> (PathBuf, String) {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("client-ocsp-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let own = rcgen::generate_simple_self_signed(vec!["a.test".to_string()]).unwrap();
    std::fs::write(dir.join("own.pem"), own.cert.pem()).unwrap();
    std::fs::write(dir.join("own.key"), own.signing_key.serialize_pem()).unwrap();
    std::fs::write(dir.join("ca.pem"), &clients.ca_pem).unwrap();
    (dir, own.cert.pem())
}

/// What the program answers to a request over TLS, with the certificate of `who` or without one. The
/// empty string: the connection was closed.
fn said(port: u16, own_pem: &str, who: Option<&Clients>) -> String {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from_pem_slice(own_pem.as_bytes()).unwrap()).unwrap();
    let builder = rustls::ClientConfig::builder().with_root_certificates(roots);
    let cfg = match who {
        Some(c) => builder
            .with_client_auth_cert(vec![CertificateDer::from_pem_slice(c.cert.as_bytes()).unwrap()], PrivateKeyDer::from_pem_slice(c.key.as_bytes()).unwrap())
            .unwrap(),
        None => builder.with_no_client_auth(),
    };
    let mut sock = connect(port);
    sock.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut conn = rustls::ClientConnection::new(Arc::new(cfg), ServerName::try_from("a.test").unwrap()).unwrap();
    let mut tls = rustls::Stream::new(&mut conn, &mut sock);
    let _ = tls.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n");
    let mut said = Vec::new();
    let _ = tls.read_to_end(&mut said);
    String::from_utf8_lossy(&said).into_owned()
}

/// A site that says what it has heard of the certificate, and turns revoked ones away.
fn site(tag: &str, clients: &Clients) -> (crate::support::Proc, u16, String) {
    let (dir, own) = files(tag, clients);
    let port = free_port();
    let d = dir.display();
    let text = format!(
        "listen: {{http: off, https: \"127.0.0.1:{port}\"}}\ntls: {{ocsp: {{timeout: 2s}}}}\nsites:\n  a.test:\n\
         \x20   tls: {{cert: \"{d}/own.pem\", key: \"{d}/own.key\"}}\n    client_auth: {{ca: \"{d}/ca.pem\", verify: optional}}\n\
         \x20   http_request:\n      - do-ocsp-request status-var txn.s reason-var txn.r\n\
         \x20     - 'deny if {{ var(txn.s) -m str revoked }}'\n      - 'return status 200 hdr X-Heard \"%[var(txn.s)]/%[var(txn.r)]\"'\n    to: \"127.0.0.1:9\"\n    health: off\n"
    );
    let proc = start(&write_config(&format!("client-ocsp-{tag}"), &text));
    (proc, port, own)
}

fn heard(answer: &str) -> Option<&str> {
    answer.lines().find_map(|l| l.split_once(": ").filter(|(n, _)| n.eq_ignore_ascii_case("x-heard")).map(|(_, v)| v.trim()))
}

#[test]
fn a_good_certificate_is_let_in_and_the_responder_is_asked_once() {
    let clients = clients(false);
    let (_proc, port, own) = site("good", &clients);
    for _ in 0..3 {
        let answer = said(port, &own, Some(&clients));
        assert_eq!(heard(&answer), Some("good/0"), "{answer}");
    }
    assert_eq!(clients.responder.asked.load(Ordering::SeqCst), 1);
    let answer = said(port, &own, None);
    assert_eq!(heard(&answer), Some("inapplicable/0"), "{answer}");
}

#[test]
fn a_revoked_certificate_is_turned_away() {
    let clients = clients(true);
    let (_proc, port, own) = site("revoked", &clients);
    let answer = said(port, &own, Some(&clients));
    assert!(answer.starts_with("HTTP/1.1 403"), "{answer}");
}

#[test]
fn a_tcp_listener_asks_before_it_calls_a_server() {
    for revoked in [false, true] {
        let clients = clients(revoked);
        let (dir, own) = files(&format!("tcp-{revoked}"), &clients);
        let (port, d) = (free_port(), dir.display());
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let to = server.local_addr().unwrap();
        std::thread::spawn(move || {
            for conn in server.incoming() {
                let Ok(mut conn) = conn else { continue };
                let _ = conn.read(&mut [0; 1024]);
                let _ = conn.write_all(b"HTTP/1.0 200 OK\r\n\r\nserved");
            }
        });
        let text = format!(
            "tcp:\n  - listen: \"127.0.0.1:{port}\"\n    to: \"{to}\"\n    health: off\n\
             \x20   tls: {{cert: \"{d}/own.pem\", key: \"{d}/own.key\", client_auth: {{ca: \"{d}/ca.pem\"}}}}\n\
             \x20   tcp_request:\n      - inspect-delay 5s\n      - content do-ocsp-request status-var sess.s\n\
             \x20     - 'content reject unless {{ var(sess.s) -m str good }}'\n"
        );
        let _proc = start(&write_config(&format!("client-ocsp-tcp-{revoked}"), &text));
        let began = Instant::now();
        let answer = said(port, &own, Some(&clients));
        assert_eq!(answer.ends_with("served"), !revoked, "{answer}");
        assert!(began.elapsed() < Duration::from_secs(4), "it does not wait for the client's bytes");
    }
}
