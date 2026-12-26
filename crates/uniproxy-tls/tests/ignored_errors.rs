//! Client certificates with errors that the operator lets pass (`crt-ignore-err`, `ca-ignore-err`): what is noted, what
//! still keeps a client out, and that nobody comes in with the certificate of somebody else.

use crate::common;

use std::io;
use std::sync::Arc;
use std::time::Duration;

use common::{Ca, Leaf, both, ca, ca_below, ca_named, crl, leaf, leaf_like, leaf_serial, leaf_validity, recv_exact, run, send_bytes};
use rcgen::{CertificateParams, DnType, ExtendedKeyUsagePurpose, GeneralSubtree, IsCa, NameConstraints};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject};
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use uniproxy_rt::{TcpListener, TcpStream};
use uniproxy_tls::{
    CertErrors, CertStore, ClientAuthPem, ClientConfig, ClientOptions, Faults, Ignored, RootsChoice, ServerConfig, TicketKeys, TlsClientStream,
    TlsParams, TlsStream, TlsVersion, client_config_with, server_config_params,
};

const BOTH: [TlsVersion; 2] = [TlsVersion::Tls12, TlsVersion::Tls13];
const DAY: time::Duration = time::Duration::days(1);

fn now() -> time::OffsetDateTime {
    time::OffsetDateTime::now_utc()
}

fn set(words: &[&str]) -> CertErrors {
    words.iter().map(|word| CertErrors::read(word).expect(word)).fold(CertErrors::NONE, |all, one| all | one)
}

fn ignored(leaf: &[&str], ca: &[&str]) -> Ignored {
    Ignored { leaf: set(leaf), ca: set(ca) }
}

struct World {
    ca: Ca,
    server: Leaf,
}

impl World {
    fn new() -> World {
        let ca = ca_named("the CA of clients");
        World { server: leaf(&ca, &["localhost"]), ca }
    }

    fn params(&self, version: TlsVersion) -> TlsParams {
        TlsParams { min: version, max: version, session_lifetime: Duration::from_secs(3600), ..TlsParams::default() }
    }

    /// A server that asks for a certificate of the CA.
    fn server(&self, params: &TlsParams, ignored: Ignored, crl: Option<&str>) -> Arc<ServerConfig> {
        let store = CertStore::from_pem(self.server.cert_pem.as_bytes(), self.server.key_pem.as_bytes()).unwrap();
        let auth = ClientAuthPem { ca_pem: self.ca.pem.as_bytes(), required: true, crl_pem: crl.map(str::as_bytes), verify_pem: None, ignored };
        server_config_params(Arc::new(store), &[], params, Some(auth)).unwrap()
    }

    /// A client that shows this chain and signs with the key of `own`.
    fn client(&self, chain: &str, own: &Leaf) -> Arc<ClientConfig> {
        let options = ClientOptions {
            roots: RootsChoice::CustomCaPem(self.ca.pem.as_bytes().to_vec()),
            identity: Some((chain.as_bytes().to_vec(), own.key_pem.as_bytes().to_vec())),
            ..ClientOptions::default()
        };
        client_config_with(options).unwrap()
    }
}

/// What the server knows of the client: whether its session was resumed, and what is wrong with its certificate.
async fn connect(server: &Arc<ServerConfig>, client: &Arc<ClientConfig>) -> io::Result<(bool, Faults)> {
    let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).expect("bind");
    let addr = l.local_addr().expect("local addr");
    let accept = async {
        let s = TlsStream::accept(l.accept().await?.0, server.clone(), Duration::from_secs(10)).await?;
        send_bytes(&s, b"x").await?;
        assert!(s.peer_cert_der().is_some());
        let session = s.negotiated().unwrap();
        Ok((session.resumed, session.faults))
    };
    let connect = async {
        let c = TlsClientStream::connect(TcpStream::connect(addr).await?, ServerName::try_from("localhost").unwrap(), client.clone()).await?;
        recv_exact(&c, 1).await
    };
    both(accept, connect).await.0
}

/// A client that comes in only if `leaf` and `ca` are ignored: with all of these, and not without any of them.
async fn needs(world: &World, what: &str, client: &Arc<ClientConfig>, crl: Option<&str>, leaf: &[&str], ca: &[&str], found: Faults) {
    for version in BOTH {
        let params = world.params(version);
        let with = |leaf: &[&str], ca: &[&str]| world.server(&params, ignored(leaf, ca), crl);
        let (_, faults) = connect(&with(leaf, ca), client).await.unwrap_or_else(|e| panic!("{what} {version:?}: {e}"));
        assert_eq!(faults, found, "{what} {version:?}");
        let (_, faults) = connect(&with(&["all"], &["all"]), client).await.unwrap_or_else(|e| panic!("{what} {version:?} all: {e}"));
        assert_eq!(faults, found, "{what} {version:?}");
        assert!(connect(&with(&[], &[]), client).await.is_err(), "{what} {version:?}: nothing is ignored");
        for i in 0..leaf.len() {
            let others = [&leaf[..i], &leaf[i + 1..]].concat();
            assert!(connect(&with(&others, ca), client).await.is_err(), "{what} {version:?}: without {}", leaf[i]);
            assert!(connect(&with(&others, &["all"]), client).await.is_err(), "{what} {version:?}: {} is not of a CA", leaf[i]);
        }
        for i in 0..ca.len() {
            let others = [&ca[..i], &ca[i + 1..]].concat();
            assert!(connect(&with(leaf, &others), client).await.is_err(), "{what} {version:?}: without {} of a CA", ca[i]);
            assert!(connect(&with(&["all"], &others), client).await.is_err(), "{what} {version:?}: {} is of a CA", ca[i]);
        }
    }
}

fn at_leaf(first: u8, last: u8) -> Faults {
    Faults { leaf: first, last, ..Faults::default() }
}

fn above(depth: u8, first: u8) -> Faults {
    Faults { ca: first, ca_depth: depth, last: first, ..Faults::default() }
}

#[test]
fn an_error_of_the_clients_own_certificate_passes_only_when_it_is_ignored_and_is_noted() {
    run(async {
        let world = World::new();
        let expired = leaf_validity(&world.ca, &["a.test"], now() - DAY * 9, now() - DAY);
        needs(&world, "expired", &world.client(&expired.cert_pem, &expired), None, &["CERT_HAS_EXPIRED"], &[], at_leaf(10, 10)).await;
        let early = leaf_validity(&world.ca, &["a.test"], now() + DAY, now() + DAY * 9);
        needs(&world, "not valid yet", &world.client(&early.cert_pem, &early), None, &["9"], &[], at_leaf(9, 9)).await;
        let own = leaf_like(None, "a.test", |_| {});
        needs(&world, "self-signed", &world.client(&own.cert_pem, &own), None, &["DEPTH_ZERO_SELF_SIGNED_CERT"], &[], at_leaf(18, 18)).await;
        // OpenSSL finds two errors in it, and so does whoever moves here with a list of errors that has been good so far.
        let foreign = leaf(&ca_named("another CA"), &["a.test"]);
        let both = ["UNABLE_TO_GET_ISSUER_CERT_LOCALLY", "UNABLE_TO_VERIFY_LEAF_SIGNATURE"];
        needs(&world, "of an unknown CA", &world.client(&foreign.cert_pem, &foreign), None, &both, &[], at_leaf(20, 21)).await;
        let forged = leaf(&ca_named("the CA of clients"), &["a.test"]);
        needs(&world, "with the name of the CA", &world.client(&forged.cert_pem, &forged), None, &["CERT_SIGNATURE_FAILURE"], &[], at_leaf(7, 7)).await;
        let of_server = leaf_like(Some(&world.ca), "a.test", |p| p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth]);
        needs(&world, "of a server", &world.client(&of_server.cert_pem, &of_server), None, &["INVALID_PURPOSE"], &[], at_leaf(26, 26)).await;
    });
}

#[test]
fn an_error_of_a_ca_passes_only_when_it_is_ignored_for_cas_and_is_noted_with_its_depth() {
    run(async {
        let world = World::new();
        let old = ca_below(&world.ca, "an old one", |p| (p.not_before, p.not_after) = (now() - DAY * 9, now() - DAY));
        let own = leaf_like(Some(&old), "a.test", |p| p.not_before = now() - DAY * 5);
        let chain = [&own.cert_pem[..], &old.pem].concat();
        needs(&world, "below an expired CA", &world.client(&chain, &own), None, &[], &["CERT_HAS_EXPIRED"], above(1, 10)).await;

        let root = ca_named("another CA");
        let (middle, own) = (ca_below(&root, "the middle", |_| {}), ca_below(&root, "nobody", |_| {}));
        let by_middle = leaf(&middle, &["a.test"]);
        let chain = [&by_middle.cert_pem[..], &middle.pem, &own.pem].concat();
        needs(&world, "of an unknown CA", &world.client(&chain, &by_middle), None, &[], &["UNABLE_TO_GET_ISSUER_CERT_LOCALLY"], above(1, 20)).await;
        let chain = [&by_middle.cert_pem[..], &root.pem, &middle.pem].concat();
        needs(&world, "with its own root", &world.client(&chain, &by_middle), None, &[], &["SELF_SIGNED_CERT_IN_CHAIN"], above(2, 19)).await;
    });
}

#[test]
fn an_error_with_a_revocation_list_passes_only_when_it_is_ignored() {
    run(async {
        let world = World::new();
        let own = leaf_serial(&world.ca, &["a.test"], 7);
        let client = world.client(&own.cert_pem, &own);
        let list = |revoked: &[u8], end| crl(&world.ca, revoked, now() + end);
        needs(&world, "revoked", &client, Some(&list(&[7], DAY)), &["CERT_REVOKED"], &[], at_leaf(23, 23)).await;
        needs(&world, "old list", &client, Some(&list(&[8], -DAY)), &["CRL_HAS_EXPIRED"], &[], at_leaf(12, 12)).await;
        needs(&world, "revoked in an old list", &client, Some(&list(&[7], -DAY)), &["CRL_HAS_EXPIRED", "CERT_REVOKED"], &[], at_leaf(12, 23)).await;
        let of_another = crl(&ca_named("another CA"), &[], now() + DAY);
        needs(&world, "no list", &client, Some(&of_another), &["UNABLE_TO_GET_CRL"], &[], at_leaf(3, 3)).await;
        let forged = crl(&ca_named("the CA of clients"), &[], now() + DAY);
        needs(&world, "a list of nobody", &client, Some(&forged), &["CRL_SIGNATURE_FAILURE"], &[], at_leaf(8, 8)).await;
        // One error does not hide the other.
        let ended = leaf_like(Some(&world.ca), "a.test", |p| {
            p.serial_number = Some(vec![7].into());
            (p.not_before, p.not_after) = (now() - DAY * 9, now() - DAY);
        });
        let client = world.client(&ended.cert_pem, &ended);
        needs(&world, "revoked and expired", &client, Some(&list(&[7], DAY)), &["CERT_REVOKED", "CERT_HAS_EXPIRED"], &[], at_leaf(23, 10)).await;
        needs(&world, "expired, and on no list", &client, Some(&list(&[8], DAY)), &["CERT_HAS_EXPIRED"], &[], at_leaf(10, 10)).await;
    });
}

/// What the verifier finds beside the errors that are ignored still counts, though it has no number here.
#[test]
fn an_error_that_cannot_be_told_apart_passes_only_with_everything() {
    run(async {
        let world = World::new();
        let only = |p: &mut CertificateParams| {
            p.name_constraints = Some(NameConstraints { permitted_subtrees: vec![GeneralSubtree::DnsName("inside.test".into())], excluded_subtrees: Vec::new() });
        };
        let limited = ca_below(&world.ca, "for inside.test", only);
        let ended = |name| {
            let own = leaf_like(Some(&limited), name, |p| (p.not_before, p.not_after) = (now() - DAY * 9, now() - DAY));
            ([&own.cert_pem[..], &limited.pem].concat(), own)
        };
        let every_name: Vec<&str> = CertErrors::known().filter(|name| *name != "all").collect();
        for version in BOTH {
            let params = world.params(version);
            let expired = world.server(&params, ignored(&["10"], &["10"]), None);
            let (chain, own) = ended("a.inside.test");
            assert_eq!(connect(&expired, &world.client(&chain, &own)).await.expect("expired, and nothing else").1, at_leaf(10, 10));
            let (chain, own) = ended("a.outside.test");
            let client = world.client(&chain, &own);
            for refusing in [
                expired,
                world.server(&params, ignored(&every_name, &every_name), None),
                world.server(&params, ignored(&["all"], &every_name), None),
                world.server(&params, ignored(&every_name, &["all"]), None),
            ] {
                assert!(connect(&refusing, &client).await.is_err(), "{version:?}: the CA may not sign for this name");
            }
            let (_, faults) = connect(&world.server(&params, ignored(&["all"], &["all"]), None), &client).await.expect("everything");
            assert_eq!(faults, at_leaf(10, 10));

            // A CA is no client, says the verifier; it has no number for that.
            let a_ca = leaf_like(Some(&world.ca), "a.test", |p| p.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained));
            let client = world.client(&a_ca.cert_pem, &a_ca);
            assert!(connect(&world.server(&params, ignored(&every_name, &every_name), None), &client).await.is_err());
            assert_eq!(connect(&world.server(&params, ignored(&["all"], &["all"]), None), &client).await.unwrap().1, at_leaf(1, 1));
        }
    });
}

/// A certificate is public. Whoever shows one has to sign the handshake with its key, whatever is ignored.
#[test]
fn nobody_comes_in_with_the_certificate_of_somebody_else() {
    run(async {
        let world = World::new();
        let good = leaf(&world.ca, &["victim.test"]);
        let expired = leaf_validity(&world.ca, &["victim.test"], now() - DAY * 9, now() - DAY);
        let foreign = leaf(&ca(), &["victim.test"]);
        let thief = leaf(&world.ca, &["thief.test"]);
        for version in BOTH {
            let server = world.server(&world.params(version), ignored(&["all"], &["all"]), None);
            for victim in [&good, &expired, &foreign] {
                assert!(connect(&server, &world.client(&victim.cert_pem, victim)).await.is_ok(), "{version:?}: with its key it may");
                let key = PrivateKeyDer::from_pem_slice(thief.key_pem.as_bytes()).unwrap();
                let key = rustls::crypto::ring::sign::any_supported_type(&key).unwrap();
                let shown = CertifiedKey::new(vec![CertificateDer::from(victim.cert_der.clone())], key);
                let mut client = (*world.client(&thief.cert_pem, &thief)).clone();
                client.client_auth_cert_resolver = Arc::new(SingleCertAndKey::from(shown));
                assert!(connect(&server, &Arc::new(client)).await.is_err(), "{version:?}: without its key it may not");
            }
            // Nor does it help to show nothing, where a certificate is required.
            let nothing = ClientOptions { roots: RootsChoice::CustomCaPem(world.ca.pem.as_bytes().to_vec()), ..ClientOptions::default() };
            assert!(connect(&server, &client_config_with(nothing).unwrap()).await.is_err());
        }
    });
}

fn keys() -> Arc<TicketKeys> {
    use base64::Engine;
    let key = |n: u8| base64::engine::general_purpose::STANDARD.encode([n; 80]) + "\n";
    Arc::new(TicketKeys::parse(&[key(1), key(2), key(3)].concat()).unwrap())
}

#[test]
fn a_session_that_is_resumed_has_the_note_and_no_other_server_takes_it() {
    run(async {
        let world = World::new();
        let expired = leaf_validity(&world.ca, &["a.test"], now() - DAY * 9, now() - DAY);
        for version in BOTH {
            for tickets in [true, false] {
                let params = TlsParams { tickets, ticket_keys: Some(keys()), session_cache: if tickets { 0 } else { 100 }, ..world.params(version) };
                let lenient = world.server(&params, ignored(&["10"], &[]), None);
                let client = world.client(&expired.cert_pem, &expired);
                assert_eq!(connect(&lenient, &client).await.expect("the first"), (false, at_leaf(10, 10)));
                for _ in 0..3 {
                    assert_eq!(connect(&lenient, &client).await.expect("again"), (true, at_leaf(10, 10)), "{version:?} {tickets}");
                }
                // They have the same keys, but not the same rules.
                let strict = world.server(&params, Ignored::default(), None);
                assert!(connect(&strict, &client).await.is_err(), "{version:?} {tickets}");
            }
        }
    });
}

/// A certificate that was good when the session began has expired meanwhile: a full handshake finds that.
#[test]
fn a_session_does_not_hide_an_error_that_has_come_since() {
    run(async {
        let world = World::new();
        let end = now() + time::Duration::seconds(3);
        let own = leaf_validity(&world.ca, &["a.test"], now() - DAY, end);
        let cases = BOTH.map(|version| (world.server(&world.params(version), ignored(&["10"], &[]), None), world.client(&own.cert_pem, &own)));
        for (server, client) in &cases {
            assert_eq!(connect(server, client).await.expect("the first"), (false, Faults::default()));
            assert_eq!(connect(server, client).await.expect("again"), (true, Faults::default()));
        }
        assert!(now() < end, "the machine is too slow for this test");
        uniproxy_rt::sleep((end + time::Duration::seconds(2) - now()).unsigned_abs()).await;
        for (server, client) in &cases {
            assert_eq!(connect(server, client).await.expect("the error is ignored"), (false, at_leaf(10, 10)));
        }
    });
}

/// Certificates that all have the same name and are of no use are not looked at for ever.
#[test]
fn a_client_with_very_many_certificates_costs_little() {
    run(async {
        let world = World::new();
        let own = leaf(&ca_named("same"), &["a.test"]);
        let mut chain = own.cert_pem.clone();
        for _ in 0..60 {
            chain += &ca_like("same").pem;
        }
        let server = world.server(&world.params(TlsVersion::Tls13), ignored(&["7", "20", "21"], &["19", "20"]), None);
        assert!(connect(&server, &world.client(&chain, &own)).await.is_err());
        let all = world.server(&world.params(TlsVersion::Tls13), ignored(&["all"], &["all"]), None);
        assert_eq!(connect(&all, &world.client(&chain, &own)).await.unwrap().1, at_leaf(1, 1));
    });
}

fn ca_like(name: &str) -> Ca {
    let mut params = CertificateParams::new(Vec::new()).unwrap();
    params.distinguished_name.push(DnType::CommonName, name);
    common::ca_of(params)
}
