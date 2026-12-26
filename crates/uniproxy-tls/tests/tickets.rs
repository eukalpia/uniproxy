//! Session ticket keys from a file (`tls-ticket-keys`): two servers that read the same file resume
//! each other's sessions, the penultimate key seals, every key of the file opens, and a file that
//! is wrong is an error that names its line and never shows the key.

use crate::common;

use std::io;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use common::{Ca, Leaf, both, ca, ca_named, crl, leaf, leaf_serial, leaf_validity, recv_exact, run, send_bytes};
use rustls::SignatureScheme;
use rustls::pki_types::ServerName;
use uniproxy_rt::{TcpListener, TcpStream};
use uniproxy_tls::{
    CertStore, ClientAuthPem, ClientConfig, ClientOptions, ClientSetup, Ignored, RootsChoice, ServedCerts, ServerConfig, TicketKeys,
    TlsClientStream, TlsParams, TlsStream, TlsVersion, TrustKind, client_config_with, server_config_params,
};

/// A key of `len` random bytes, in base64 as `openssl base64 -A` writes it.
fn key(len: usize) -> String {
    let mut bytes = vec![0u8; len];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut bytes).expect("random");
    base64(&bytes)
}

fn base64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// A file of these keys, one per line.
fn file(keys: &[&str]) -> String {
    keys.iter().map(|k| format!("{k}\n")).collect()
}

fn keys_of(text: &str) -> Arc<TicketKeys> {
    Arc::new(TicketKeys::parse(text).expect("a good file"))
}

fn params(keys: Option<Arc<TicketKeys>>, min: TlsVersion, max: TlsVersion) -> TlsParams {
    TlsParams { min, max, ticket_keys: keys, ..TlsParams::default() }
}

fn server(srv: &Leaf, p: &TlsParams) -> Arc<ServerConfig> {
    let store = CertStore::from_pem(srv.cert_pem.as_bytes(), srv.key_pem.as_bytes()).expect("store");
    server_config_params(Arc::new(store), &[], p, None).expect("server config")
}

fn client(ca: &Ca, min: TlsVersion, max: TlsVersion) -> Arc<ClientConfig> {
    let o = ClientOptions {
        roots: RootsChoice::CustomCaPem(ca.pem.as_bytes().to_vec()),
        params: params(None, min, max),
        ..ClientOptions::default()
    };
    client_config_with(o).unwrap()
}

async fn handshake(cfg: Arc<ServerConfig>, client: Arc<ClientConfig>) -> (io::Result<TlsStream>, io::Result<TlsClientStream>) {
    let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).expect("bind");
    let addr = l.local_addr().expect("local addr");
    let server = async {
        let (tcp, _) = l.accept().await?;
        TlsStream::accept(tcp, cfg, Duration::from_secs(10)).await
    };
    let connect = async {
        let tcp = TcpStream::connect(addr).await?;
        TlsClientStream::connect(tcp, ServerName::try_from("localhost".to_string()).unwrap(), client).await
    };
    both(server, connect).await
}

/// Whether a client that holds the ticket of `first` resumes on `second`. The client takes the
/// ticket in while it reads, as in `params.rs`.
async fn resumes(first: Arc<ServerConfig>, second: Arc<ServerConfig>, client: Arc<ClientConfig>) -> bool {
    let (s, c) = handshake(first, client.clone()).await;
    let (s, c) = (s.expect("first server"), c.expect("first client"));
    both(send_bytes(&s, b"x"), recv_exact(&c, 1)).await.0.expect("send");
    let (_s, c) = handshake(second, client).await;
    c.expect("second handshake").negotiated().unwrap().resumed
}

const BOTH: [(TlsVersion, TlsVersion); 2] = [(TlsVersion::Tls12, TlsVersion::Tls12), (TlsVersion::Tls13, TlsVersion::Tls13)];

#[test]
fn two_servers_with_the_same_file_resume_each_others_sessions() {
    run(async {
        let ca = ca();
        let srv = leaf(&ca, &["localhost"]);
        let text = file(&[&key(80), &key(80), &key(80)]);
        for (min, max) in BOTH {
            let a = server(&srv, &params(Some(keys_of(&text)), min, max));
            let b = server(&srv, &params(Some(keys_of(&text)), min, max));
            assert!(resumes(a, b, client(&ca, min, max)).await, "{min:?}");
        }
    });
}

#[test]
fn a_server_with_other_keys_does_not_resume() {
    run(async {
        let ca = ca();
        let srv = leaf(&ca, &["localhost"]);
        let a = file(&[&key(48), &key(48), &key(48)]);
        let b = file(&[&key(48), &key(48), &key(48)]);
        for (min, max) in BOTH {
            let first = server(&srv, &params(Some(keys_of(&a)), min, max));
            let other = server(&srv, &params(Some(keys_of(&b)), min, max));
            assert!(!resumes(first, other, client(&ca, min, max)).await, "{min:?}");
        }
    });
}

#[test]
fn the_penultimate_key_seals_and_every_key_of_the_file_opens() {
    run(async {
        let ca = ca();
        let srv = leaf(&ca, &["localhost"]);
        let (k1, k2, k3, k4, k5) = (key(80), key(80), key(80), key(80), key(80));
        for (min, max) in BOTH {
            // The first server seals with its penultimate key, k2.
            let sealer = server(&srv, &params(Some(keys_of(&file(&[&k1, &k2, &k3]))), min, max));
            // Second file holds k2 as its first key: it opens k2's tickets, and seals with k4.
            let opener = server(&srv, &params(Some(keys_of(&file(&[&k2, &k3, &k4]))), min, max));
            assert!(resumes(sealer.clone(), opener, client(&ca, min, max)).await, "k2 is in the file: {min:?}");
            // A file that has k3 (the last key of the sealer, not its penultimate) and not k2 opens none of
            // the sealer's tickets: only the penultimate key seals.
            let stranger = server(&srv, &params(Some(keys_of(&file(&[&k3, &k4, &k5]))), min, max));
            assert!(!resumes(sealer, stranger, client(&ca, min, max)).await, "no k2 in the file: {min:?}");
        }
    });
}

/// What the client has shown is in the ticket, and rustls asks nobody for a certificate again.
#[test]
fn a_ticket_does_not_open_a_server_that_asks_clients_for_more() {
    run(async {
        let ca = ca();
        let srv = leaf(&ca, &["localhost"]);
        let text = file(&[&key(80), &key(80), &key(80)]);
        for (min, max) in BOTH {
            let open = server(&srv, &params(Some(keys_of(&text)), min, max));
            let store = CertStore::from_pem(srv.cert_pem.as_bytes(), srv.key_pem.as_bytes()).expect("store");
            let auth = ClientAuthPem { ca_pem: ca.pem.as_bytes(), required: true, crl_pem: None, verify_pem: None, ignored: Ignored::default() };
            let closed = server_config_params(Arc::new(store), &[], &params(Some(keys_of(&text)), min, max), Some(auth)).unwrap();
            let client = client(&ca, min, max);
            assert!(resumes(open.clone(), open, client.clone()).await, "{min:?}");
            assert!(handshake(closed, client).await.0.is_err(), "it has no certificate: {min:?}");
        }
    });
}

/// Several listeners of a process have one file of keys.
#[test]
fn a_ticket_does_not_open_another_listener() {
    run(async {
        let ca = ca();
        let srv = leaf(&ca, &["localhost"]);
        let text = file(&[&key(80), &key(80), &key(80)]);
        for (min, max) in BOTH {
            let at = |name: Option<&str>| server(&srv, &TlsParams { tickets_at: name.map(Arc::from), ..params(Some(keys_of(&text)), min, max) });
            for (given, shown, opens) in [
                (None, None, true),
                (Some("a"), Some("a"), true),
                (None, Some("a"), false),
                (Some("a"), None, false),
                (Some("a"), Some("b"), false),
            ] {
                assert_eq!(resumes(at(given), at(shown), client(&ca, min, max)).await, opens, "{min:?} {given:?} {shown:?}");
            }
        }
    });
}

/// The error of a file, and its text.
fn refused(text: &str) -> String {
    TicketKeys::parse(text).expect_err("a bad file is refused").to_string()
}

#[test]
fn a_bad_file_is_an_error_with_its_line_and_no_key_in_it() {
    let good = (key(48), key(48), key(48));
    // Not base64.
    let text = format!("{}\n{}\nnot base64!!\n", good.0, good.1);
    let e = refused(&text);
    assert!(e.contains("строка 3:") && e.contains("base64"), "{e}");
    // Two keys are too few.
    let e = refused(&file(&[&good.0, &good.1]));
    assert!(e.contains("не меньше 3"), "{e}");
    // A key of 47 bytes.
    let short = base64(&[7u8; 47]);
    let e = refused(&file(&[&good.0, &good.1, &short]));
    assert!(e.contains("строка 3:") && e.contains("47"), "{e}");
    // AES-128 and AES-256 keys in one file.
    let e = refused(&file(&[&good.0, &good.1, &key(80)]));
    assert!(e.contains("строка 3:") && e.contains("не той длины"), "{e}");
    // The same name twice: the first 16 bytes of the key.
    let twin = base64(&[&[9u8; 16][..], &[1u8; 32][..]].concat());
    let twin2 = base64(&[&[9u8; 16][..], &[2u8; 32][..]].concat());
    let e = refused(&file(&[&twin, &good.1, &twin2]));
    assert!(e.contains("строка 3:") && e.contains("имя"), "{e}");
    // An empty line in the middle.
    let e = refused(&format!("{}\n\n{}\n{}\n", good.0, good.1, good.2));
    assert!(e.contains("строка 2:"), "{e}");
    // The key bytes are not in any message.
    for e in [refused(&format!("{}\n{}\n", good.0, good.1)), refused(&file(&[&good.0, &good.1, &short]))] {
        assert!(!e.contains(&good.0) && !e.contains(&good.1), "{e}");
    }
}

/// A server with the session settings of `tune.ssl`.
fn sessions(srv: &Leaf, tickets: bool, cache: usize, lifetime: Duration, min: TlsVersion, max: TlsVersion) -> Arc<ServerConfig> {
    let p = TlsParams { tickets, session_cache: cache, session_lifetime: lifetime, min, max, ..TlsParams::default() };
    server(srv, &p)
}

#[test]
fn a_session_id_is_resumed_only_while_the_cache_keeps_it() {
    run(async {
        let ca = ca();
        let srv = leaf(&ca, &["localhost"]);
        for (min, max) in BOTH {
            // No cache: no session IDs, so a client without tickets does not resume.
            let none = sessions(&srv, false, 0, Duration::from_secs(300), min, max);
            assert!(!resumes(none.clone(), none, client(&ca, min, max)).await, "cachesize 0: {min:?}");
            // Lifetime of zero: a stored session is already too old.
            let old = sessions(&srv, false, 20_000, Duration::ZERO, min, max);
            assert!(!resumes(old.clone(), old, client(&ca, min, max)).await, "lifetime 0: {min:?}");
            // A full cache: those who came later push the first one out.
            let few = sessions(&srv, false, 2, Duration::from_secs(300), min, max);
            let clients = [(); 3].map(|()| client(&ca, min, max));
            for client in &clients {
                let (s, c) = handshake(few.clone(), client.clone()).await;
                both(send_bytes(&s.expect("s"), b"x"), recv_exact(&c.expect("c"), 1)).await.0.expect("send");
            }
            let [first, _, last] = clients;
            for (client, kept) in [(last, true), (first, false)] {
                let (_s, c) = handshake(few.clone(), client).await;
                assert_eq!(c.expect("again").negotiated().unwrap().resumed, kept, "{min:?}");
            }
        }
    });
}

#[test]
fn a_ticket_older_than_the_lifetime_is_not_opened() {
    run(async {
        let ca = ca();
        let srv = leaf(&ca, &["localhost"]);
        for (min, max) in BOTH {
            let zero = sessions(&srv, true, 20_000, Duration::ZERO, min, max);
            assert!(!resumes(zero.clone(), zero, client(&ca, min, max)).await, "a ticket of lifetime 0: {min:?}");
            let long = sessions(&srv, true, 20_000, Duration::from_secs(3600), min, max);
            assert!(resumes(long.clone(), long, client(&ca, min, max)).await, "a ticket of an hour: {min:?}");
        }
    });
}

fn client_with_cert(ca: &Ca, identity: &Leaf, min: TlsVersion, max: TlsVersion) -> Arc<ClientConfig> {
    let o = ClientOptions {
        roots: RootsChoice::CustomCaPem(ca.pem.as_bytes().to_vec()),
        identity: Some((identity.cert_pem.as_bytes().to_vec(), identity.key_pem.as_bytes().to_vec())),
        params: params(None, min, max),
        ..ClientOptions::default()
    };
    client_config_with(o).unwrap()
}

/// Two listeners that share `ticket_keys` and the same CA must not accept each other's tickets
/// when their `client_sigalgs` policies differ.
#[test]
fn a_ticket_does_not_open_under_stricter_client_sigalgs() {
    run(async {
        let ca = ca();
        let srv = leaf(&ca, &["localhost"]);
        let p256_client = leaf(&ca, &["client.test"]);
        let text = file(&[&key(80), &key(80), &key(80)]);
        for (min, max) in BOTH {
            let auth = ClientAuthPem { ca_pem: ca.pem.as_bytes(), required: true, crl_pem: None, verify_pem: None, ignored: Ignored::default() };
            let loose_store = Arc::new(CertStore::from_pem(srv.cert_pem.as_bytes(), srv.key_pem.as_bytes()).unwrap());
            let strict_store = Arc::new(CertStore::from_pem(srv.cert_pem.as_bytes(), srv.key_pem.as_bytes()).unwrap());
            let loose = server_config_params(loose_store, &[], &params(Some(keys_of(&text)), min, max), Some(auth)).unwrap();
            let mut strict_params = params(Some(keys_of(&text)), min, max);
            strict_params.client_sigalgs = vec![SignatureScheme::ECDSA_NISTP384_SHA384];
            let strict = server_config_params(strict_store, &[], &strict_params, Some(auth)).unwrap();

            let client = client_with_cert(&ca, &p256_client, min, max);
            // The P-256 client authenticates to `loose` and receives a ticket, then tries `strict`.
            assert!(resumes(loose.clone(), loose, client.clone()).await, "{min:?}");
            let (s, _) = handshake(strict, client).await;
            assert!(s.is_err(), "P-256 ticket must not bypass P-384 client_sigalgs: {min:?}");
        }
    });
}

/// Revoking a client certificate via `commit_trust` must invalidate tickets issued before the CRL
/// update, even when shared `ticket_keys` stay the same.
#[test]
fn committing_a_new_crl_invalidates_tickets_for_revoked_clients() {
    run(async {
        let ca = ca();
        let srv = leaf(&ca, &["localhost"]);
        let cli = leaf_serial(&ca, &["client.test"], 7);
        let next_update = time::OffsetDateTime::now_utc() + time::Duration::days(7);
        let empty_crl = crl(&ca, &[], next_update);
        let revoked_crl = crl(&ca, &[7], next_update);
        let text = file(&[&key(80), &key(80), &key(80)]);
        for (min, max) in BOTH {
            let served = Arc::new(ServedCerts::default());
            let store = Arc::new(CertStore::from_pem(srv.cert_pem.as_bytes(), srv.key_pem.as_bytes()).unwrap());
            let p = params(Some(keys_of(&text)), min, max);
            let setup = ClientSetup {
                ca: ("ca.pem", ca.pem.as_bytes()),
                crl: Some(("crl.pem", empty_crl.as_bytes())),
                verify: None,
                required: true,
                ignored: Ignored::default(),
                ca_names: true,
                alpn: &[],
                params: &p,
            };
            let live = served.client_config(store, setup).unwrap();
            let client = client_with_cert(&ca, &cli, min, max);
            // Valid before revocation: resumes normally.
            assert!(resumes(live.get(), live.get(), client.clone()).await, "{min:?}");
            // Commit a CRL revoking serial 7: old ticket must not resume, and full handshake must fail.
            served.set_trust(TrustKind::Crl, "crl.pem", &revoked_crl, false).unwrap();
            served.commit_trust(TrustKind::Crl, "crl.pem").unwrap();
            let (s, _) = handshake(live.get(), client).await;
            assert!(s.is_err(), "revoked client resumed after CRL commit: {min:?}");
        }
    });
}

/// A list of revoked certificates that is too old refuses every certificate that needs it (`crl-file`), also the one
/// that has been shown already: a session is resumed only as long as the list is current. That of another CA in
/// the same file does not matter.
#[test]
fn a_session_with_a_certificate_is_resumed_only_while_the_revocation_list_is_current() {
    run(async {
        let (ca, other) = (ca(), ca_named("another CA"));
        let srv = leaf(&ca, &["localhost"]);
        let cli = leaf(&ca, &["client.test"]);
        let now = time::OffsetDateTime::now_utc();
        let end = now + time::Duration::seconds(3);
        let week = time::Duration::days(7);
        let ends = crl(&ca, &[], end);
        let stays = [crl(&other, &[], now + time::Duration::seconds(1)), crl(&ca, &[], now + week)].concat();
        let text = file(&[&key(80), &key(80), &key(80)]);
        let mut cases = Vec::new();
        for (min, max) in BOTH {
            for tickets in [true, false] {
                let p = TlsParams { tickets, session_cache: if tickets { 0 } else { 100 }, session_lifetime: Duration::from_secs(3600), ..params(Some(keys_of(&text)), min, max) };
                let make = |crl: &str| {
                    let store = Arc::new(CertStore::from_pem(srv.cert_pem.as_bytes(), srv.key_pem.as_bytes()).unwrap());
                    let auth = ClientAuthPem { ca_pem: ca.pem.as_bytes(), required: true, crl_pem: Some(crl.as_bytes()), verify_pem: None, ignored: Ignored::default() };
                    server_config_params(store, &[], &p, Some(auth)).unwrap()
                };
                let of = |crl: &str| (make(crl), client_with_cert(&ca, &cli, min, max));
                cases.push((format!("{min:?} tickets: {tickets}"), of(&ends), of(&stays)));
            }
        }
        for (what, (server, client), (other_server, other_client)) in &cases {
            assert!(resumes(server.clone(), server.clone(), client.clone()).await, "{what}: the list is current");
            assert!(resumes(other_server.clone(), other_server.clone(), other_client.clone()).await, "{what}");
        }
        assert!(time::OffsetDateTime::now_utc() < end, "the machine is too slow for this test");
        let left = end + time::Duration::seconds(1) - time::OffsetDateTime::now_utc();
        uniproxy_rt::sleep(left.try_into().unwrap()).await;
        for (what, (server, client), (other_server, other_client)) in &cases {
            assert!(handshake(server.clone(), client.clone()).await.0.is_err(), "{what}: the list is too old");
            let (s, _) = handshake(other_server.clone(), other_client.clone()).await;
            assert!(s.expect("the list of its own CA is current").negotiated().unwrap().resumed, "{what}");
        }
    });
}

async fn handshake_sni(cfg: Arc<ServerConfig>, client: Arc<ClientConfig>) -> (io::Result<TlsStream>, io::Result<TlsClientStream>) {
    let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).expect("bind");
    let addr = l.local_addr().expect("local addr");
    let server = async {
        let (tcp, _) = l.accept().await?;
        TlsStream::accept_with(tcp, None, |_| cfg, Duration::from_secs(10)).await
    };
    let connect = async {
        let tcp = TcpStream::connect(addr).await?;
        TlsClientStream::connect(tcp, ServerName::try_from("localhost".to_string()).unwrap(), client).await
    };
    both(server, connect).await
}

/// An expired client certificate must not keep authenticating via session resumption (tickets or
/// session cache, TLS 1.2 or TLS 1.3, accept or accept_with), while a still-valid certificate
/// stays a genuine resumption without falling back to a full handshake.
#[test]
fn an_expired_client_certificate_does_not_resume_while_a_valid_one_does() {
    run(async {
        let ca = ca();
        let srv = leaf(&ca, &["localhost"]);
        let now = time::OffsetDateTime::now_utc();
        let short_end = now + time::Duration::seconds(2);
        let short_cert = leaf_validity(&ca, &["short.test"], now - time::Duration::seconds(60), short_end);
        let long_cert = leaf_validity(&ca, &["long.test"], now - time::Duration::seconds(60), now + time::Duration::hours(1));
        let text = file(&[&key(80), &key(80), &key(80)]);
        let auth = ClientAuthPem { ca_pem: ca.pem.as_bytes(), required: true, crl_pem: None, verify_pem: None, ignored: Ignored::default() };

        let make = |p: &TlsParams| {
            let store = Arc::new(CertStore::from_pem(srv.cert_pem.as_bytes(), srv.key_pem.as_bytes()).unwrap());
            server_config_params(store, &[], p, Some(auth)).unwrap()
        };

        // Five modes: TLS 1.2 & 1.3 shared ticket_keys, TLS 1.2 & 1.3 stateful SessionCache, and TLS 1.3 accept_with + Random tickets.
        let mut cases = Vec::new();
        for (tag, min, max) in [("tls12-tickets", TlsVersion::Tls12, TlsVersion::Tls12), ("tls13-tickets", TlsVersion::Tls13, TlsVersion::Tls13)] {
            let p = TlsParams { min, max, ticket_keys: Some(keys_of(&text)), session_lifetime: Duration::from_secs(3600), ..TlsParams::default() };
            cases.push((tag, make(&p), make(&p), client_with_cert(&ca, &short_cert, min, max), client_with_cert(&ca, &long_cert, min, max), false));
        }
        for (tag, min, max) in [("tls12-cache", TlsVersion::Tls12, TlsVersion::Tls12), ("tls13-cache", TlsVersion::Tls13, TlsVersion::Tls13)] {
            let p = TlsParams { min, max, tickets: false, session_cache: 100, session_lifetime: Duration::from_secs(3600), ..TlsParams::default() };
            let cfg = make(&p);
            cases.push((tag, cfg.clone(), cfg, client_with_cert(&ca, &short_cert, min, max), client_with_cert(&ca, &long_cert, min, max), false));
        }
        {
            let p = TlsParams { min: TlsVersion::Tls13, max: TlsVersion::Tls13, session_lifetime: Duration::from_secs(3600), ..TlsParams::default() };
            let cfg = make(&p);
            cases.push(("tls13-sni-random", cfg.clone(), cfg, client_with_cert(&ca, &short_cert, TlsVersion::Tls13, TlsVersion::Tls13), client_with_cert(&ca, &long_cert, TlsVersion::Tls13, TlsVersion::Tls13), true));
        }

        // Before `short_cert` expires: both clients authenticate and resume (including a resumed
        // round that may issue a refreshed ticket).
        for (tag, s1, s2, short_cli, long_cli, use_sni) in &cases {
            for (who, cli) in [("short", short_cli), ("long", long_cli)] {
                let (s, c) = if *use_sni { handshake_sni(s1.clone(), cli.clone()).await } else { handshake(s1.clone(), cli.clone()).await };
                let (s, c) = (s.unwrap_or_else(|e| panic!("{tag}/{who} first server: {e}")), c.unwrap_or_else(|e| panic!("{tag}/{who} first client: {e}")));
                assert!(!s.negotiated().unwrap().resumed, "{tag}/{who} first should be full");
                both(send_bytes(&s, b"x"), recv_exact(&c, 1)).await.0.expect("exchange");
                let (s, c) = if *use_sni { handshake_sni(s2.clone(), cli.clone()).await } else { handshake(s2.clone(), cli.clone()).await };
                let (s, c) = (s.unwrap_or_else(|e| panic!("{tag}/{who} resumed server: {e}")), c.unwrap_or_else(|e| panic!("{tag}/{who} resumed client: {e}")));
                assert!(s.negotiated().unwrap().resumed, "{tag}/{who} should resume while still valid");
                both(send_bytes(&s, b"y"), recv_exact(&c, 1)).await.0.expect("exchange 2");
            }
        }

        // Wait until `short_cert` is strictly past its `not_after`.
        let wait_until = short_end + time::Duration::seconds(2);
        let remaining = (wait_until - time::OffsetDateTime::now_utc()).max(time::Duration::ZERO);
        uniproxy_rt::sleep(Duration::from_millis(remaining.whole_milliseconds() as u64)).await;

        // After expiry: `short_cert` must be refused, while `long_cert` must STILL resume!
        for (tag, _, s2, short_cli, long_cli, use_sni) in &cases {
            let (s, _) = if *use_sni { handshake_sni(s2.clone(), short_cli.clone()).await } else { handshake(s2.clone(), short_cli.clone()).await };
            assert!(s.is_err(), "{tag}: expired client certificate resumed after expiry");

            let (s, c) = if *use_sni { handshake_sni(s2.clone(), long_cli.clone()).await } else { handshake(s2.clone(), long_cli.clone()).await };
            let (s, c) = (s.unwrap_or_else(|e| panic!("{tag}/long after server: {e}")), c.unwrap_or_else(|e| panic!("{tag}/long after client: {e}")));
            assert!(s.negotiated().unwrap().resumed, "{tag}: still-valid client certificate must stay a resumption");
            assert!(c.negotiated().unwrap().resumed, "{tag}: client must observe resumption");
        }
    });
}
