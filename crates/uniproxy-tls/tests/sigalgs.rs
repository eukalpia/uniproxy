//! `sigalgs` and `client-sigalgs` over real loopback handshakes: what a server signs with, what it
//! accepts from client certificates, what a client accepts from a server and signs its own
//! certificate with, in TLS 1.2 and 1.3. Keys that no listed algorithm fits are refused at load.

use crate::common;

use std::io;
use std::sync::Arc;
use std::time::Duration;

use common::{Ca, Leaf, both, ca, leaf, leaf_with, run};
use rcgen::{PKCS_ECDSA_P384_SHA384, PKCS_ED25519};
use rustls::SignatureScheme;
use rustls::pki_types::ServerName;
use uniproxy_rt::{TcpListener, TcpStream};
use uniproxy_tls::{
    CertStore, ClientAuthPem, ClientConfig, ClientOptions, Ignored, RootsChoice, ServerConfig, TlsClientStream, TlsParams, TlsStream,
    ServedCerts, TlsVersion, check_sigalgs, client_config_with, read_sigalgs, server_config_params, sigalg_names, sigalg_schemes,
};

const P256: SignatureScheme = SignatureScheme::ECDSA_NISTP256_SHA256;
const P384: SignatureScheme = SignatureScheme::ECDSA_NISTP384_SHA384;

fn name(s: &str) -> ServerName<'static> {
    ServerName::try_from(s.to_string()).expect("server name")
}

fn versions(min: TlsVersion, max: TlsVersion) -> TlsParams {
    TlsParams { min, max, ..TlsParams::default() }
}

/// A server with `params` that presents `srv` for every name and, with `client`, asks for
/// client certificates.
fn server(srv: &Leaf, params: &TlsParams, client: Option<ClientAuthPem<'_>>) -> Arc<ServerConfig> {
    let store = CertStore::from_pem(srv.cert_pem.as_bytes(), srv.key_pem.as_bytes()).expect("store");
    server_config_params(Arc::new(store), &[], params, client).expect("server config")
}

/// Client options that trust `ca` and nothing else, with `params`.
fn trusting(ca: &Ca, params: TlsParams) -> ClientOptions {
    ClientOptions { roots: RootsChoice::CustomCaPem(ca.pem.as_bytes().to_vec()), params, ..ClientOptions::default() }
}

/// The same, presenting `cert` as the client certificate.
fn with_identity(ca: &Ca, cert: &Leaf, params: TlsParams) -> ClientOptions {
    let mut c = trusting(ca, params);
    c.identity = Some((cert.cert_pem.as_bytes().to_vec(), cert.key_pem.as_bytes().to_vec()));
    c
}

/// One handshake over a loopback socket, the server with `cfg` and the client with `client`.
async fn handshake(
    cfg: Arc<ServerConfig>,
    client: Arc<ClientConfig>,
) -> (io::Result<TlsStream>, io::Result<TlsClientStream>) {
    let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).expect("bind");
    let addr = l.local_addr().expect("local addr");
    let server = async {
        let (tcp, _peer) = l.accept().await?;
        TlsStream::accept(tcp, cfg, Duration::from_secs(10)).await
    };
    let connect = async {
        let tcp = TcpStream::connect(addr).await?;
        TlsClientStream::connect(tcp, name("localhost"), client).await
    };
    both(server, connect).await
}

fn ok_both((server, client): (io::Result<TlsStream>, io::Result<TlsClientStream>)) {
    server.expect("server handshake");
    client.expect("client handshake");
}

/// The client finishes first in TLS 1.3, so a refusal of its certificate shows on the server only.
fn refused((server, _client): (io::Result<TlsStream>, io::Result<TlsClientStream>)) {
    assert!(server.is_err(), "server accepted the client");
}

fn failed_both((server, client): (io::Result<TlsStream>, io::Result<TlsClientStream>)) {
    assert!(server.is_err(), "server accepted the handshake");
    assert!(client.is_err(), "client finished the handshake");
}

const BOTH: [(TlsVersion, TlsVersion); 2] = [(TlsVersion::Tls12, TlsVersion::Tls12), (TlsVersion::Tls13, TlsVersion::Tls13)];

#[test]
fn the_list_names_are_read_as_openssl_reads_them() {
    let read = |list| sigalg_schemes(&read_sigalgs(list).unwrap().0).unwrap();
    assert_eq!(read("ECDSA+SHA256"), [P256]);
    assert_eq!(read("ecdsa+sha256:ecdsa_secp384r1_sha384"), [P256, P384]);
    assert_eq!(read("RSA-PSS+SHA256:rsa_pss_rsae_sha256"), [SignatureScheme::RSA_PSS_SHA256]);
    assert_eq!(read("ed25519"), [SignatureScheme::ED25519]);
    assert_eq!(read("ECDSA+SHA384:ECDSA+SHA256:ECDSA+SHA384"), [P384, P256], "the order is kept, a repeat is counted once");
}

#[test]
fn a_name_rustls_cannot_use_is_an_error_that_lists_the_possible_ones() {
    for bad in ["ECDSA+SHA512", "ECDSA+SHA1", "RSA+SHA1", "ed448", "DSA+SHA256", "rsa_pss_pss_sha256", "NOPE"] {
        let e = read_sigalgs(bad).expect_err(bad).to_string();
        assert!(e.contains(&format!("\"{bad}\"")) && e.contains("есть ECDSA+SHA256,"), "{e}");
    }
    for empty in ["", "ECDSA+SHA256:"] {
        assert!(read_sigalgs(empty).is_err(), "{empty:?} is not a list");
    }
    assert_eq!(read_sigalgs(&sigalg_names().join(":")).unwrap(), (sigalg_names(), vec![]));
}

/// A list only takes away: without a name that rustls has nothing for, it lets nobody in whom it kept out.
#[test]
fn names_that_only_openssl_has_are_left_out_while_something_is_left() {
    let read = |list| read_sigalgs(list).map(|(names, skipped)| (names.join(" "), skipped.join(" ")));
    let of = |names: &str, skipped: &str| (names.to_owned(), skipped.to_owned());
    assert_eq!(read("RSA+SHA1:ECDSA+SHA256:ed448:PSS+SHA256").unwrap(), of("ECDSA+SHA256 RSA-PSS+SHA256", "RSA+SHA1 ed448"));
    assert_eq!(read("?mldsa99:ed25519").unwrap(), of("ed25519", "mldsa99"));
    for wrong in ["ECDSA+SHA256:NOPE", "ECDSA+SHA256:ECDSA+SHA3", "?NOPE", "RSA+SHA1:DSA+SHA1"] {
        assert!(read(wrong).is_err(), "{wrong}");
    }
}

#[test]
fn a_server_signs_with_the_algorithms_of_its_list_in_both_versions() {
    run(async {
        let ca = ca();
        let srv = leaf(&ca, &["localhost"]);
        for (min, max) in BOTH {
            let mut p = versions(min, max);
            p.sigalgs = vec![P256];
            // The client accepts every algorithm, so the server's choice is the list's.
            ok_both(handshake(server(&srv, &p, None), client_config_with(trusting(&ca, versions(min, max))).unwrap()).await);
        }
    });
}

#[test]
fn a_client_that_accepts_fewer_algorithms_refuses_the_server_in_both_versions() {
    run(async {
        let ca = ca();
        let srv = leaf(&ca, &["localhost"]);
        for (min, max) in BOTH {
            let mut p = versions(min, max);
            p.sigalgs = vec![P384];
            let mut c = trusting(&ca, versions(min, max));
            c.params.sigalgs = vec![P256];
            failed_both(handshake(server(&srv, &p, None), client_config_with(c).unwrap()).await);
        }
    });
}

#[test]
fn a_server_list_without_a_fitting_algorithm_is_an_error_at_load() {
    let ca = ca();
    let srv = leaf(&ca, &["localhost"]);
    let store = CertStore::from_pem(srv.cert_pem.as_bytes(), srv.key_pem.as_bytes()).expect("store");
    check_sigalgs(store.keys(), &[P256]).expect("a P-256 key fits ECDSA+SHA256");
    check_sigalgs(store.keys(), &[]).expect("no list, no limit");
    let e = check_sigalgs(store.keys(), &[P384]).expect_err("a P-256 key does not fit ECDSA+SHA384").to_string();
    assert!(e.contains("ECDSA"), "{e}");
    let ed = leaf_with(&ca, &["ed.test"], &PKCS_ED25519);
    let store = CertStore::from_pem(ed.cert_pem.as_bytes(), ed.key_pem.as_bytes()).expect("store");
    assert!(check_sigalgs(store.keys(), &[P256]).is_err(), "an Ed25519 key does not fit ECDSA");
    check_sigalgs(store.keys(), &[SignatureScheme::ED25519, P256]).expect("one fitting entry is enough");
}

#[test]
fn a_server_refuses_a_client_certificate_outside_its_client_list_in_both_versions() {
    run(async {
        let ca = ca();
        let srv = leaf(&ca, &["localhost"]);
        let p256 = leaf(&ca, &["client.test"]);
        let p384 = leaf_with(&ca, &["client.test"], &PKCS_ECDSA_P384_SHA384);
        for (min, max) in BOTH {
            let mut p = versions(min, max);
            p.client_sigalgs = vec![P384];
            let cfg = server(&srv, &p, Some(ClientAuthPem { ca_pem: ca.pem.as_bytes(), required: true, crl_pem: None, verify_pem: None, ignored: Ignored::default() }));
            // A P-256 client certificate signs with P-256: not in the server's list.
            let mut c = with_identity(&ca, &p256, versions(min, max));
            c.params.client_sigalgs = vec![P256];
            refused(handshake(cfg.clone(), client_config_with(c).unwrap()).await);
            // A P-384 one, signing with P-384, is accepted.
            let mut c = with_identity(&ca, &p384, versions(min, max));
            c.params.client_sigalgs = vec![P384];
            ok_both(handshake(cfg, client_config_with(c).unwrap()).await);
        }
    });
}

#[test]
fn a_client_identity_without_a_fitting_algorithm_is_an_error_at_load() {
    let ca = ca();
    let p256 = leaf(&ca, &["client.test"]);
    let mut c = with_identity(&ca, &p256, TlsParams::default());
    c.params.client_sigalgs = vec![P384];
    assert!(client_config_with(c).is_err(), "the P-256 key of the identity does not fit");
}

#[test]
fn a_client_refuses_a_backend_that_signs_outside_its_list_in_both_versions() {
    run(async {
        let ca = ca();
        let p256 = leaf(&ca, &["localhost"]);
        let p384 = leaf_with(&ca, &["localhost"], &PKCS_ECDSA_P384_SHA384);
        for (min, max) in BOTH {
            let mut c = trusting(&ca, versions(min, max));
            c.params.sigalgs = vec![P384];
            // The backend signs with P-256, which the client does not accept.
            failed_both(handshake(server(&p256, &versions(min, max), None), client_config_with(c.clone()).unwrap()).await);
            // P-384 is accepted.
            ok_both(handshake(server(&p384, &versions(min, max), None), client_config_with(c).unwrap()).await);
        }
    });
}

#[test]
fn a_client_signs_its_certificate_only_with_its_client_list() {
    run(async {
        let ca = ca();
        let srv = leaf(&ca, &["localhost"]);
        let p384 = leaf_with(&ca, &["client.test"], &PKCS_ECDSA_P384_SHA384);
        let mut p = versions(TlsVersion::Tls12, TlsVersion::Tls13);
        p.client_sigalgs = vec![P384];
        let cfg = server(&srv, &p, Some(ClientAuthPem { ca_pem: ca.pem.as_bytes(), required: true, crl_pem: None, verify_pem: None, ignored: Ignored::default() }));
        let mut c = with_identity(&ca, &p384, versions(TlsVersion::Tls12, TlsVersion::Tls13));
        c.params.client_sigalgs = vec![P384];
        ok_both(handshake(cfg, client_config_with(c).unwrap()).await);
    });
}

#[test]
fn a_listener_limit_takes_the_certificate_that_fits_it_whatever_the_order() {
    run(async {
        let ca = ca();
        let p384 = leaf_with(&ca, &["localhost"], &PKCS_ECDSA_P384_SHA384);
        let p256 = leaf(&ca, &["localhost"]);
        // Both orders: a choice that ignores the limit takes whichever of the two comes first.
        for order in [[&p384, &p256], [&p256, &p384]] {
            let served = Arc::new(ServedCerts::default());
            let listener = served.listener();
            for (i, c) in order.iter().enumerate() {
                let name = format!("site{i}.pem");
                let left = listener.add(&name, c.cert_pem.as_bytes(), c.key_pem.as_bytes(), &["localhost".to_string()]);
                assert!(left.expect("certificate").is_empty());
            }
            listener.publish();
            for (min, max) in BOTH {
                let mut p = versions(min, max);
                p.sigalgs = vec![P256];
                let cfg = server_config_params(listener.resolver(), &[], &p, None).expect("server config");
                ok_both(handshake(cfg, client_config_with(trusting(&ca, versions(min, max))).unwrap()).await);
            }
            assert!(listener.resolver().check_sigalgs(&[P256]).is_ok(), "one of the two is enough for the name");
            assert!(listener.resolver().check_sigalgs(&[SignatureScheme::ED25519]).is_err());
        }
    });
}
