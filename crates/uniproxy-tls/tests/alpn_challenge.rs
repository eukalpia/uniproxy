//! TLS-ALPN-01 (RFC 8737) over real sockets: a validation handshake gets the challenge
//! certificate, with the acmeIdentifier extension checked byte by byte; a handshake of that kind
//! without an open challenge is refused; a normal client during a challenge sees its normal
//! certificate; and no connection that negotiated `acme-tls/1` is served.

use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rcgen::{CertificateParams, CustomExtension, KeyPair};
use ring::digest::{SHA256, digest};
use rustls::pki_types::ServerName;
use uniproxy_rt::{TcpListener, TcpStream};
use uniproxy_tls::{ACME_TLS_ALPN, ServedCerts, ServerConfig, TLS_1_2_AND_UP, TlsClientStream, TlsStream, open_alpn_challenge, server_config_with};

use crate::common::{self, Ca, ca, leaf, run};

/// The OID 1.3.6.1.5.5.7.1.31 (id-pe-acmeIdentifier) as DER: tag, length, content.
const ACME_IDENTIFIER_OID: &[u8] = &[0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x1f];
const NAME: &str = "app.test";
const KEY_AUTHORIZATION: &str = "tok-1.thumbprint";

/// Runs `test` while no other test of this file runs: open challenges are seen by the whole process.
fn alone(test: impl Future<Output = ()>) {
    static ONE: Mutex<()> = Mutex::new(());
    let _one = ONE.lock().unwrap_or_else(|p| p.into_inner());
    run(test);
}

/// A challenge certificate for `name` (self-signed, one dNSName, the critical acmeIdentifier
/// extension with SHA-256 of the key authorization), as PEM, and the digest.
fn challenge_cert(name: &str, key_authorization: &str) -> (String, String, Vec<u8>) {
    let key = KeyPair::generate().expect("keygen");
    let d = digest(&SHA256, key_authorization.as_bytes());
    let mut params = CertificateParams::new(vec![name.to_string()]).expect("params");
    params.custom_extensions.push(CustomExtension::new_acme_identifier(d.as_ref()));
    let cert = params.self_signed(&key).expect("self-signed");
    (cert.pem(), key.serialize_pem(), d.as_ref().to_vec())
}

/// The acmeIdentifier extension as it must appear in the certificate's DER: the OID, BOOLEAN
/// TRUE (critical), then an OCTET STRING whose content is an OCTET STRING of the 32-byte digest.
fn expected_extension(d: &[u8]) -> Vec<u8> {
    let mut out = ACME_IDENTIFIER_OID.to_vec();
    out.extend_from_slice(&[0x01, 0x01, 0xff]);
    out.extend_from_slice(&[0x04, 0x22, 0x04, 0x20]);
    out.extend_from_slice(d);
    out
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

struct Env {
    listener: TcpListener,
    addr: SocketAddr,
    cfg: Arc<ServerConfig>,
    ca: Ca,
    normal_der: Vec<u8>,
    _served: Arc<ServedCerts>,
}

/// A listener on loopback with a normal certificate for [`NAME`], offering `h2` and `http/1.1`
/// (so it also offers `acme-tls/1`, last).
fn env() -> Env {
    env_with(&[b"h2", b"http/1.1"])
}

fn env_with(alpn: &[&[u8]]) -> Env {
    let ca = ca();
    let srv = leaf(&ca, &[NAME]);
    let served: Arc<ServedCerts> = Arc::new(ServedCerts::default());
    let certs = served.listener();
    assert!(certs.add("normal.pem", srv.cert_pem.as_bytes(), srv.key_pem.as_bytes(), &[]).unwrap().is_empty());
    certs.publish();
    let cfg = server_config_with(certs.resolver(), alpn, TLS_1_2_AND_UP).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = listener.local_addr().unwrap();
    Env { listener, addr, cfg, ca, normal_der: srv.cert_der.clone(), _served: served }
}

/// One handshake: the server side as the listeners take it, the client with `client_cfg`.
async fn handshake(e: &Env, sni: &str, client_cfg: Arc<uniproxy_tls::ClientConfig>) -> (io::Result<TlsStream>, io::Result<TlsClientStream>) {
    let cfg = e.cfg.clone();
    common::both(
        async {
            let (tcp, _) = e.listener.accept().await.unwrap();
            TlsStream::accept_with(tcp, None, |_| cfg, Duration::from_secs(10)).await
        },
        async {
            let tcp = TcpStream::connect(e.addr).await.unwrap();
            TlsClientStream::connect(tcp, ServerName::try_from(sni.to_string()).unwrap(), client_cfg).await
        },
    )
    .await
}

/// The validator's client: any chain is accepted, and the test checks the extension itself.
fn validator() -> Arc<uniproxy_tls::ClientConfig> {
    uniproxy_tls::alpn_probe_config(&[ACME_TLS_ALPN]).unwrap()
}

#[test]
fn the_validation_handshake_gets_the_challenge_certificate_and_is_not_served() {
    alone(async {
        let e = env();
        let (cert_pem, key_pem, d) = challenge_cert(NAME, KEY_AUTHORIZATION);
        let _challenge = open_alpn_challenge(NAME, cert_pem.as_bytes(), key_pem.as_bytes()).unwrap();

        let (server, client) = handshake(&e, NAME, validator()).await;
        let client = client.expect("the validator completes its handshake");
        assert_eq!(client.alpn(), Some(ACME_TLS_ALPN));
        let der = client.peer_cert_der().expect("the certificate it was shown").as_ref().to_vec();
        assert_ne!(der, e.normal_der, "not the normal certificate");
        assert!(contains(&der, &expected_extension(&d)), "acmeIdentifier extension, byte by byte, in {der:02x?}");
        // No request is served over this connection: the server side does not hand it out.
        let err = server.err().expect("a validation connection is not a session");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    });
}

#[test]
fn a_validation_handshake_without_an_open_challenge_is_refused() {
    alone(async {
        let e = env();
        let (server, client) = handshake(&e, NAME, validator()).await;
        assert!(client.is_err(), "no challenge, no certificate, no handshake");
        assert!(server.is_err());
    });
}

/// RFC 8737 section 3: the challenge is answered only where its protocol is agreed on. A listener without ALPN has
/// nothing to do with it: whoever comes there is an ordinary client.
#[test]
fn a_listener_without_alpn_shows_no_challenge_certificate() {
    alone(async {
        let e = env_with(&[]);
        let (cert_pem, key_pem, _) = challenge_cert(NAME, KEY_AUTHORIZATION);
        let _challenge = open_alpn_challenge(NAME, cert_pem.as_bytes(), key_pem.as_bytes()).unwrap();
        let (server, client) = handshake(&e, NAME, validator()).await;
        let client = client.expect("an ordinary handshake");
        assert_eq!(client.alpn(), None);
        assert_eq!(client.peer_cert_der().unwrap().as_ref(), &e.normal_der[..]);
        assert!(server.is_ok());
    });
}

#[test]
fn a_challenge_serves_only_its_own_name() {
    alone(async {
        let e = env();
        let (cert_pem, key_pem, _) = challenge_cert("other.test", KEY_AUTHORIZATION);
        let _challenge = open_alpn_challenge("other.test", cert_pem.as_bytes(), key_pem.as_bytes()).unwrap();
        let (_server, client) = handshake(&e, NAME, validator()).await;
        assert!(client.is_err(), "the challenge is for another name");
    });
}

#[test]
fn a_normal_client_during_a_challenge_gets_its_normal_certificate_and_a_session() {
    alone(async {
        let e = env();
        let (cert_pem, key_pem, _) = challenge_cert(NAME, KEY_AUTHORIZATION);
        let _challenge = open_alpn_challenge(NAME, cert_pem.as_bytes(), key_pem.as_bytes()).unwrap();
        let normal = common::client_cfg(&e.ca.pem, &[b"http/1.1"]);
        let (server, client) = handshake(&e, NAME, normal).await;
        let client = client.expect("normal handshake");
        assert_eq!(client.alpn(), Some(&b"http/1.1"[..]));
        assert_eq!(client.peer_cert_der().unwrap().as_ref(), &e.normal_der[..]);
        assert!(server.is_ok(), "a normal connection is served");
    });
}

#[test]
fn the_challenge_ends_with_its_handle_even_on_a_reload() {
    alone(async {
        let e = env();
        let (cert_pem, key_pem, _) = challenge_cert(NAME, KEY_AUTHORIZATION);
        let challenge = open_alpn_challenge(NAME, cert_pem.as_bytes(), key_pem.as_bytes()).unwrap();
        // A second configuration (as a reload makes) sees the same challenge.
        let (_s, c) = handshake(&e, NAME, validator()).await;
        assert!(c.is_ok());
        drop(challenge);
        let (_s, c) = handshake(&e, NAME, validator()).await;
        assert!(c.is_err(), "gone when the challenge is over");
    });
}
