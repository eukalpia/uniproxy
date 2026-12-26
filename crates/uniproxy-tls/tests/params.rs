//! TLS parameters over real loopback handshakes: versions, cipher suites, curves, tickets,
//! client certificates with revocation, and `verify_host` (the name checked apart from the SNI).

use crate::common;

use std::io;
use std::sync::Arc;
use std::time::Duration;

use common::{Ca, Leaf, both, ca, crl, leaf, leaf_serial, recv_exact, run, send_bytes};
use rustls::pki_types::ServerName;
use uniproxy_rt::{TcpListener, TcpStream};
use uniproxy_tls::{
    CertStore, CipherOrder, ClientAuthPem, ClientConfig, ClientOptions, Ignored, RootsChoice, ServerConfig, TlsClientStream, TlsParams,
    TlsStream, TlsVersion, client_config_with, crls_from_pem, server_config_params,
};

fn name(s: &str) -> ServerName<'static> {
    ServerName::try_from(s.to_string()).expect("server name")
}

/// A server that presents `srv` for every name (it is the default certificate).
fn server(srv: &Leaf, params: &TlsParams, client: Option<ClientAuthPem<'_>>) -> Arc<ServerConfig> {
    let store = CertStore::from_pem(srv.cert_pem.as_bytes(), srv.key_pem.as_bytes()).expect("store");
    server_config_params(Arc::new(store), &[], params, client).expect("server config")
}

/// Client options that trust `ca` and nothing else.
fn trusting(ca: &Ca) -> ClientOptions {
    ClientOptions { roots: RootsChoice::CustomCaPem(ca.pem.as_bytes().to_vec()), ..ClientOptions::default() }
}

/// One handshake over a loopback socket: the server accepts with `cfg`, the client connects
/// with the SNI `sni`. Returns both outcomes.
async fn handshake(
    cfg: Arc<ServerConfig>,
    client: Arc<ClientConfig>,
    sni: &str,
) -> (io::Result<TlsStream>, io::Result<TlsClientStream>) {
    let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).expect("bind");
    let addr = l.local_addr().expect("local addr");
    let server = async {
        let (tcp, _peer) = l.accept().await?;
        TlsStream::accept(tcp, cfg, Duration::from_secs(10)).await
    };
    let connect = async {
        let tcp = TcpStream::connect(addr).await?;
        TlsClientStream::connect(tcp, name(sni), client).await
    };
    both(server, connect).await
}

/// Asserts that the handshake succeeded on both sides and returns the client's view.
fn ok_both(
    (server, client): (io::Result<TlsStream>, io::Result<TlsClientStream>),
) -> (TlsStream, TlsClientStream) {
    let server = server.expect("server handshake");
    let client = client.expect("client handshake");
    (server, client)
}

/// Asserts that the handshake failed on both sides (the failing side closes the socket).
fn failed_both((server, client): (io::Result<TlsStream>, io::Result<TlsClientStream>)) {
    assert!(server.is_err(), "server accepted the handshake");
    assert!(client.is_err(), "client finished the handshake");
}

/// Asserts that the server refused the client. In TLS 1.3 the client has finished its own
/// handshake before the server checks the client certificate, so only the server side fails.
fn refused_by_server((server, _client): (io::Result<TlsStream>, io::Result<TlsClientStream>)) {
    assert!(server.is_err(), "server accepted the client");
}

fn params(min: TlsVersion, max: TlsVersion) -> TlsParams {
    TlsParams { min, max, ..TlsParams::default() }
}

#[test]
fn min_1_3_refuses_a_client_that_offers_only_1_2() {
    run(async {
        let ca = ca();
        let srv = leaf(&ca, &["localhost"]);
        let cfg = server(&srv, &params(TlsVersion::Tls13, TlsVersion::Tls13), None);
        let mut c = trusting(&ca);
        c.params = params(TlsVersion::Tls12, TlsVersion::Tls12);
        failed_both(handshake(cfg, client_config_with(c).unwrap(), "localhost").await);
    });
}

#[test]
fn max_1_2_refuses_a_client_that_offers_only_1_3() {
    run(async {
        let ca = ca();
        let srv = leaf(&ca, &["localhost"]);
        let cfg = server(&srv, &params(TlsVersion::Tls12, TlsVersion::Tls12), None);
        let mut c = trusting(&ca);
        c.params = params(TlsVersion::Tls13, TlsVersion::Tls13);
        failed_both(handshake(cfg, client_config_with(c).unwrap(), "localhost").await);
    });
}

#[test]
fn the_versions_negotiated_are_the_allowed_ones() {
    run(async {
        let ca = ca();
        let srv = leaf(&ca, &["localhost"]);
        // Server 1.2 only, client that allows both: TLS 1.2 is chosen.
        let cfg = server(&srv, &params(TlsVersion::Tls12, TlsVersion::Tls12), None);
        let (s, c) = ok_both(handshake(cfg, client_config_with(trusting(&ca)).unwrap(), "localhost").await);
        assert_eq!(s.negotiated().unwrap().protocol, "TLSv1.2");
        assert_eq!(c.negotiated().unwrap().protocol, "TLSv1.2");
    });
}

#[test]
fn negotiated_suite_and_curve_are_the_configured_ones_in_tls13() {
    run(async {
        let ca = ca();
        let srv = leaf(&ca, &["localhost"]);
        let mut p = params(TlsVersion::Tls13, TlsVersion::Tls13);
        p.cipher_suites = vec!["TLS_AES_128_GCM_SHA256".into()];
        p.curves = vec!["P-256".into()];
        let cfg = server(&srv, &p, None);
        let (s, c) = ok_both(handshake(cfg, client_config_with(trusting(&ca)).unwrap(), "localhost").await);
        let n = s.negotiated().unwrap();
        assert_eq!((n.protocol, n.cipher, n.curve), ("TLSv1.3", Some("TLS_AES_128_GCM_SHA256"), Some("P-256")));
        assert_eq!(c.negotiated().unwrap().cipher, Some("TLS_AES_128_GCM_SHA256"));
    });
}

#[test]
fn negotiated_suite_and_curve_are_the_configured_ones_in_tls12() {
    run(async {
        let ca = ca();
        let srv = leaf(&ca, &["localhost"]);
        // The spelling is OpenSSL's; the leaf key is ECDSA P-256, so the ECDSA suite is usable.
        let mut p = params(TlsVersion::Tls12, TlsVersion::Tls12);
        p.cipher_suites = vec!["ECDHE-ECDSA-AES256-GCM-SHA384".into()];
        p.curves = vec!["secp384r1".into()];
        let cfg = server(&srv, &p, None);
        let (s, _c) = ok_both(handshake(cfg, client_config_with(trusting(&ca)).unwrap(), "localhost").await);
        let n = s.negotiated().unwrap();
        assert_eq!((n.protocol, n.cipher, n.curve), ("TLSv1.2", Some("ECDHE-ECDSA-AES256-GCM-SHA384"), Some("P-384")));
    });
}

/// Both sides have both suites, and each has the other one first.
#[test]
fn the_order_that_counts_is_the_configured_one() {
    run(async {
        let ca = ca();
        let srv = leaf(&ca, &["localhost"]);
        for (order, wanted) in [
            (CipherOrder::Client, "TLS_AES_128_GCM_SHA256"),
            (CipherOrder::Server, "TLS_CHACHA20_POLY1305_SHA256"),
        ] {
            let mut p = params(TlsVersion::Tls13, TlsVersion::Tls13);
            p.cipher_suites = vec!["TLS_CHACHA20_POLY1305_SHA256".into(), "TLS_AES_128_GCM_SHA256".into()];
            p.cipher_order = order;
            let mut c = trusting(&ca);
            c.params = params(TlsVersion::Tls13, TlsVersion::Tls13);
            c.params.cipher_suites = vec!["TLS_AES_128_GCM_SHA256".into(), "TLS_CHACHA20_POLY1305_SHA256".into()];
            let (s, _c) = ok_both(handshake(server(&srv, &p, None), client_config_with(c).unwrap(), "localhost").await);
            assert_eq!(s.negotiated().unwrap().cipher, Some(wanted), "{order:?}");
        }
    });
}

#[test]
fn a_client_that_offers_no_configured_suite_is_refused() {
    run(async {
        let ca = ca();
        let srv = leaf(&ca, &["localhost"]);
        let mut p = params(TlsVersion::Tls13, TlsVersion::Tls13);
        p.cipher_suites = vec!["TLS_AES_128_GCM_SHA256".into()];
        let cfg = server(&srv, &p, None);
        let mut c = trusting(&ca);
        c.params = params(TlsVersion::Tls13, TlsVersion::Tls13);
        c.params.cipher_suites = vec!["TLS_CHACHA20_POLY1305_SHA256".into()];
        failed_both(handshake(cfg, client_config_with(c).unwrap(), "localhost").await);
    });
}

#[test]
fn resumption_works_with_tickets_on_and_with_tickets_off() {
    // With `tickets: false` there is no ticket key: rustls keeps the session in the server's
    // session cache and hands out an ID instead (HAProxy `no-tls-tickets`). Both resume.
    run(async {
        let ca = ca();
        let srv = leaf(&ca, &["localhost"]);
        for tickets in [true, false] {
            let p = TlsParams { tickets, ..TlsParams::default() };
            let cfg = server(&srv, &p, None);
            // The same client configuration twice: the second handshake resumes.
            let client = client_config_with(trusting(&ca)).unwrap();
            let (s, c) = ok_both(handshake(cfg.clone(), client.clone(), "localhost").await);
            // The ticket follows the handshake; the client takes it in while reading.
            both(send_bytes(&s, b"x"), recv_exact(&c, 1)).await.0.expect("send");
            let (_s, c) = ok_both(handshake(cfg, client, "localhost").await);
            assert!(c.negotiated().unwrap().resumed, "tickets: {tickets}");
        }
    });
}

#[test]
fn session_reuse_off_makes_every_handshake_a_full_one() {
    // `session_reuse: false` (HAProxy `no-ssl-reuse`): the same client configuration resumes
    // only while reuse is on.
    run(async {
        let ca = ca();
        let srv = leaf(&ca, &["localhost"]);
        for reuse in [true, false] {
            let cfg = server(&srv, &TlsParams::default(), None);
            let client = client_config_with(ClientOptions { session_reuse: reuse, ..trusting(&ca) }).unwrap();
            let (s, c) = ok_both(handshake(cfg.clone(), client.clone(), "localhost").await);
            both(send_bytes(&s, b"x"), recv_exact(&c, 1)).await.0.expect("send");
            let (_s, c) = ok_both(handshake(cfg, client, "localhost").await);
            assert_eq!(c.negotiated().unwrap().resumed, reuse, "session_reuse: {reuse}");
        }
    });
}

/// A server requiring client certificates, with `crl_pem` (if any) for them.
fn mtls_server(ca: &Ca, srv: &Leaf, crl_pem: Option<&[u8]>, required: bool) -> Arc<ServerConfig> {
    server(
        srv,
        &TlsParams::default(),
        Some(ClientAuthPem { ca_pem: ca.pem.as_bytes(), required, crl_pem, verify_pem: None, ignored: Ignored::default() }),
    )
}

fn with_identity(ca: &Ca, leaf: &Leaf) -> ClientOptions {
    let mut c = trusting(ca);
    c.identity = Some((leaf.cert_pem.as_bytes().to_vec(), leaf.key_pem.as_bytes().to_vec()));
    c
}

#[test]
fn a_client_certificate_is_presented_and_verified() {
    run(async {
        let ca = ca();
        let srv = leaf(&ca, &["localhost"]);
        let cli = leaf(&ca, &["client.test"]);
        let cfg = mtls_server(&ca, &srv, None, true);
        let (s, _c) = ok_both(handshake(cfg, client_config_with(with_identity(&ca, &cli)).unwrap(), "localhost").await);
        assert_eq!(s.peer_cert_der().map(|c| c.as_ref().to_vec()), Some(cli.cert_der.clone()));
    });
}

#[test]
fn a_required_client_certificate_is_needed() {
    run(async {
        let ca = ca();
        let srv = leaf(&ca, &["localhost"]);
        let cfg = mtls_server(&ca, &srv, None, true);
        refused_by_server(handshake(cfg, client_config_with(trusting(&ca)).unwrap(), "localhost").await);
    });
}

#[test]
fn a_revoked_client_certificate_is_refused_and_a_good_one_is_not() {
    run(async {
        let ca = ca();
        let srv = leaf(&ca, &["localhost"]);
        let good = leaf_serial(&ca, &["good.test"], 8);
        let revoked = leaf_serial(&ca, &["bad.test"], 7);
        let list = crl(&ca, &[7], time_in_days(30));
        let cfg = mtls_server(&ca, &srv, Some(list.as_bytes()), true);
        refused_by_server(handshake(cfg.clone(), client_config_with(with_identity(&ca, &revoked)).unwrap(), "localhost").await);
        let (s, _c) = ok_both(handshake(cfg, client_config_with(with_identity(&ca, &good)).unwrap(), "localhost").await);
        assert!(s.peer_cert_der().is_some());
    });
}

#[test]
fn an_expired_crl_refuses_every_client_certificate_it_covers() {
    run(async {
        let ca = ca();
        let srv = leaf(&ca, &["localhost"]);
        let good = leaf_serial(&ca, &["good.test"], 8);
        // nextUpdate in the past: OpenSSL refuses with CRL_HAS_EXPIRED, and so do we.
        let list = crl(&ca, &[7], time_in_days(-1));
        let cfg = mtls_server(&ca, &srv, Some(list.as_bytes()), true);
        refused_by_server(handshake(cfg, client_config_with(with_identity(&ca, &good)).unwrap(), "localhost").await);
    });
}

#[test]
fn a_certificate_whose_ca_has_no_crl_is_refused_when_a_crl_is_set() {
    run(async {
        let ca = ca();
        let other = common::ca();
        let srv = leaf(&ca, &["localhost"]);
        let good = leaf_serial(&ca, &["good.test"], 8);
        // The list is signed by another CA, so the status of `good` is unknown: refused.
        let list = crl(&other, &[], time_in_days(30));
        let cfg = mtls_server(&ca, &srv, Some(list.as_bytes()), true);
        refused_by_server(handshake(cfg, client_config_with(with_identity(&ca, &good)).unwrap(), "localhost").await);
    });
}

#[test]
fn an_unparsable_crl_stops_the_configuration() {
    assert!(crls_from_pem(b"not a list").is_err());
    let ca = ca();
    let srv = leaf(&ca, &["localhost"]);
    let store = CertStore::from_pem(srv.cert_pem.as_bytes(), srv.key_pem.as_bytes()).expect("store");
    let r = server_config_params(
        Arc::new(store),
        &[],
        &TlsParams::default(),
        Some(ClientAuthPem { ca_pem: ca.pem.as_bytes(), required: true, crl_pem: Some(b"-----BEGIN X509 CRL-----\nAAAA\n-----END X509 CRL-----\n"), verify_pem: None, ignored: Ignored::default() }),
    );
    assert!(r.is_err());
}

#[test]
fn verify_host_is_the_name_checked_and_the_sni_stays() {
    run(async {
        let ca = ca();
        // The certificate names right.test; the client sends front.test as SNI.
        let srv = leaf(&ca, &["right.test"]);
        let cfg = server(&srv, &TlsParams::default(), None);

        let mut right = trusting(&ca);
        right.verify_host = Some(name("right.test"));
        let (s, _c) = ok_both(handshake(cfg.clone(), client_config_with(right).unwrap(), "front.test").await);
        assert_eq!(s.sni(), Some("front.test"), "the SNI is still the requested name");

        let mut wrong = trusting(&ca);
        wrong.verify_host = Some(name("wrong.test"));
        failed_both(handshake(cfg.clone(), client_config_with(wrong).unwrap(), "front.test").await);

        // Without verify_host the SNI is checked against the certificate, as before.
        failed_both(handshake(cfg, client_config_with(trusting(&ca)).unwrap(), "front.test").await);
    });
}

#[test]
fn a_client_certificate_for_the_backend_is_presented_to_a_server_that_requires_it() {
    run(async {
        let ca = ca();
        let srv = leaf(&ca, &["localhost"]);
        let cli = leaf(&ca, &["proxy.test"]);
        let cfg = mtls_server(&ca, &srv, None, true);
        // Without the identity the same server refuses.
        refused_by_server(handshake(cfg.clone(), client_config_with(trusting(&ca)).unwrap(), "localhost").await);
        let (s, _c) = ok_both(handshake(cfg, client_config_with(with_identity(&ca, &cli)).unwrap(), "localhost").await);
        assert_eq!(s.peer_cert_der().map(|c| c.as_ref().to_vec()), Some(cli.cert_der.clone()));
    });
}

/// An offset from now, in days; negative for the past.
fn time_in_days(days: i64) -> time::OffsetDateTime {
    time::OffsetDateTime::now_utc() + time::Duration::days(days)
}

#[test]
fn a_backend_with_a_revoked_certificate_is_refused_by_the_crl() {
    run(async {
        let ca = ca();
        let revoked = leaf_serial(&ca, &["localhost"], 9);
        let good = leaf_serial(&ca, &["localhost"], 10);
        let list = crl(&ca, &[9], time_in_days(30));
        let plain = server(&revoked, &TlsParams::default(), None);
        let mut c = trusting(&ca);
        c.crl_pem = Some(list.as_bytes().to_vec());
        // The server's certificate is on the list: the client refuses it.
        let (_s, client) = handshake(plain, client_config_with(c.clone()).unwrap(), "localhost").await;
        assert!(client.is_err(), "revoked backend certificate accepted");
        // Another certificate of the same CA passes the same list.
        let (_s, client) = handshake(server(&good, &TlsParams::default(), None), client_config_with(c).unwrap(), "localhost").await;
        client.expect("good backend certificate");
    });
}

#[test]
fn a_backend_crl_that_expired_refuses_its_certificates() {
    run(async {
        let ca = ca();
        let srv = leaf_serial(&ca, &["localhost"], 10);
        let list = crl(&ca, &[], time_in_days(-1));
        let mut c = trusting(&ca);
        c.crl_pem = Some(list.as_bytes().to_vec());
        let (_s, client) = handshake(server(&srv, &TlsParams::default(), None), client_config_with(c).unwrap(), "localhost").await;
        assert!(client.is_err(), "expired CRL accepted");
    });
}
