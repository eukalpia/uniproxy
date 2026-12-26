//! The ClientHello, certificate chain and backend facts (7.3.4): the bytes the context holds,
//! read by the fetches. The expected bytes are written out here by hand, not read back from the
//! code under test.

use std::borrow::Cow;

use crate::fetch_common::{i, int, run, s, text};
use uniproxy_acl::ctx::TestCtx;
use uniproxy_acl::fact::Fact;
use uniproxy_acl::sample::Sample;

/// A ClientHello with GREASE values in the lists, as a browser sends one.
fn hello_bytes() -> Vec<u8> {
    let mut body = vec![0x03, 0x03]; // legacy_version TLS 1.2
    body.extend([0x11; 32]); // random
    body.push(0); // no session id
    body.extend([0x00, 0x06, 0x0a, 0x0a, 0x13, 0x01, 0xc0, 0x2f]); // GREASE, TLS_AES_128_GCM, ECDHE-RSA
    body.extend([0x01, 0x00]); // null compression
    let mut ext = Vec::new();
    let mut add = |t: u16, data: &[u8]| {
        ext.extend(t.to_be_bytes());
        ext.extend((data.len() as u16).to_be_bytes());
        ext.extend(data);
    };
    add(0, &[0x00, 0x09, 0x00, 0x00, 0x06, b'a', b'.', b't', b'e', b's', b't']); // server_name: a.test
    add(10, &[0x00, 0x06, 0x2a, 0x2a, 0x00, 0x1d, 0x00, 0x17]); // supported_groups: GREASE, x25519, p256
    add(11, &[0x02, 0x01, 0x00]); // ec_point_formats: uncompressed, 0 ...
    add(13, &[0x00, 0x04, 0x04, 0x03, 0x08, 0x04]); // signature_algorithms
    add(43, &[0x06, 0x3a, 0x3a, 0x03, 0x04, 0x03, 0x03]); // supported_versions: GREASE, 1.3, 1.2
    body.extend((ext.len() as u16).to_be_bytes());
    body.extend(ext);
    let mut hs = vec![0x01];
    hs.extend(&(body.len() as u32).to_be_bytes()[1..]);
    hs.extend(body);
    let mut rec = vec![0x16, 0x03, 0x01];
    rec.extend((hs.len() as u16).to_be_bytes());
    rec.extend(hs);
    rec
}

fn with_hello() -> TestCtx {
    TestCtx { facts: vec![(Fact::ClientHello, Sample::Bin(Cow::Owned(hello_bytes())))], ..TestCtx::default() }
}

fn bin(sample: Option<Sample<'_>>) -> Option<Vec<u8>> {
    match sample? {
        Sample::Bin(c) => Some(c.into_owned()),
        other => panic!("expected binary, got {other:?}"),
    }
}

#[test]
fn ciphers_as_sent_and_without_grease() {
    let ctx = with_hello();
    assert_eq!(bin(run("ssl_fc_cipherlist_bin", &ctx, &[])), Some(vec![0x0a, 0x0a, 0x13, 0x01, 0xc0, 0x2f]));
    assert_eq!(bin(run("ssl_fc_cipherlist_bin", &ctx, &[i(1)])), Some(vec![0x13, 0x01, 0xc0, 0x2f]));
    assert_eq!(text(run("ssl_fc_cipherlist_hex", &ctx, &[])).as_deref(), Some("0A0A1301C02F"));
    assert_eq!(text(run("ssl_fc_cipherlist_hex", &ctx, &[i(1)])).as_deref(), Some("1301C02F"));
    assert_eq!(
        text(run("ssl_fc_cipherlist_str", &ctx, &[i(1)])).as_deref(),
        Some("TLS_AES_128_GCM_SHA256,ECDHE-RSA-AES128-GCM-SHA256")
    );
    assert_eq!(
        text(run("ssl_fc_cipherlist_str", &ctx, &[])).as_deref(),
        Some("UNKNOWN(0a0a),TLS_AES_128_GCM_SHA256,ECDHE-RSA-AES128-GCM-SHA256")
    );
    // XXH64 of the whole list, GREASE included, seed 0 (the reference implementation).
    let expected = xxhash_rust::xxh64::xxh64(&[0x0a, 0x0a, 0x13, 0x01, 0xc0, 0x2f], 0) as i64;
    assert_eq!(int(run("ssl_fc_cipherlist_xxh", &ctx, &[])), Some(expected));
}

#[test]
fn lists_and_the_version_of_the_hello() {
    let ctx = with_hello();
    // The extensions in the order they were sent, as their types.
    assert_eq!(bin(run("ssl_fc_extlist_bin", &ctx, &[])), Some(vec![0, 0, 0, 10, 0, 11, 0, 13, 0, 43]));
    assert_eq!(bin(run("ssl_fc_eclist_bin", &ctx, &[i(1)])), Some(vec![0x00, 0x1d, 0x00, 0x17]));
    assert_eq!(bin(run("ssl_fc_eclist_bin", &ctx, &[])), Some(vec![0x2a, 0x2a, 0x00, 0x1d, 0x00, 0x17]));
    assert_eq!(bin(run("ssl_fc_ecformats_bin", &ctx, &[])), Some(vec![0x01, 0x00]));
    assert_eq!(bin(run("ssl_fc_sigalgs_bin", &ctx, &[])), Some(vec![0x04, 0x03, 0x08, 0x04]));
    assert_eq!(bin(run("ssl_fc_supported_versions_bin", &ctx, &[i(1)])), Some(vec![0x03, 0x04, 0x03, 0x03]));
    assert_eq!(int(run("ssl_fc_protocol_hello_id", &ctx, &[])), Some(0x0303));
}

#[test]
fn no_hello_no_sample_and_a_plain_connection_has_none() {
    let plain = TestCtx::default();
    assert!(run("ssl_fc_cipherlist_bin", &plain, &[]).is_none());
    assert!(run("ssl_fc_protocol_hello_id", &plain, &[]).is_none());
    let garbage = TestCtx { facts: vec![(Fact::ClientHello, Sample::Bin(Cow::Owned(vec![1, 2, 3])))], ..TestCtx::default() };
    assert!(run("ssl_fc_cipherlist_bin", &garbage, &[]).is_none());
}

/// A root, an intermediate under it and a leaf under the intermediate, all made here. The names
/// are set as the only CN: rcgen's default CN would come first otherwise.
fn chain() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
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
    let mut leaf = CertificateParams::new(vec!["server.test".to_string()]).unwrap();
    leaf.distinguished_name = named("server.test");
    let leaf_cert = leaf.signed_by(&leaf_key, &mid_issuer).unwrap();
    (leaf_cert.der().to_vec(), mid_cert.der().to_vec(), root_cert.der().to_vec())
}

#[test]
fn the_client_chain_and_its_root() {
    let (leaf, mid, root) = chain();
    let way = [leaf, mid].concat();
    let (_, parsed) = x509_parser::parse_x509_certificate(&root).unwrap();
    let name = parsed.tbs_certificate.subject.as_raw().to_vec();
    let fact = |which, bytes: &[u8]| (which, Sample::Bin(Cow::Owned(bytes.to_vec())));
    let ctx = TestCtx { facts: vec![fact(Fact::ClientChain, &way), fact(Fact::ClientRoot, &name)], ..TestCtx::default() };
    assert_eq!(bin(run("ssl_c_chain_der", &ctx, &[])), Some(way.clone()));
    assert_eq!(text(run("ssl_c_r_dn", &ctx, &[s("CN")])).as_deref(), Some("Test Root"));
    assert_eq!(text(run("ssl_c_r_dn", &ctx, &[])).as_deref(), Some("/CN=Test Root"));
    // The certificates alone say nothing of who is above them.
    let without = TestCtx { facts: vec![fact(Fact::ClientChain, &way)], ..TestCtx::default() };
    assert!(run("ssl_c_r_dn", &without, &[]).is_none());
    // Errors stay 0: a certificate that fails the check never reaches a rule.
    assert_eq!(int(run("ssl_c_err", &ctx, &[])), None, "no TLS connection, no value");
}

#[test]
fn the_backend_certificate_is_the_first_of_its_chain() {
    let (leaf, mid, _) = chain();
    let ctx = TestCtx {
        ssl: true,
        facts: vec![(Fact::BackendChain, Sample::Bin(Cow::Owned([leaf.clone(), mid.clone()].concat())))],
        ..TestCtx::default()
    };
    assert_eq!(bin(run("ssl_s_der", &ctx, &[])), Some(leaf.clone()));
    assert_eq!(text(run("ssl_s_s_dn", &ctx, &[s("CN")])).as_deref(), Some("server.test"));
    assert_eq!(text(run("ssl_s_i_dn", &ctx, &[s("CN")])).as_deref(), Some("Test Intermediate"));
    assert_eq!(bin(run("ssl_s_chain_der", &ctx, &[])), Some([leaf.clone(), mid].concat()));
    assert_eq!(bin(run("ssl_s_sha1", &ctx, &[])).map(|d| d.len()), Some(20));
    let sha1 = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, &leaf);
    assert_eq!(bin(run("ssl_s_sha1", &ctx, &[])), Some(sha1.as_ref().to_vec()));
    // Without a backend connection there is nothing.
    assert!(run("ssl_s_der", &TestCtx::default(), &[]).is_none());
}

#[test]
fn sni_to_the_backend_and_the_certificate_name() {
    use uniproxy_acl::ctx::{BackConn, TlsSession};
    let backend = BackConn {
        server_addr: None,
        local_addr: None,
        server_id: 1,
        up: true,
        initial_weight: 1,
        weight: 1,
        reused: false,
        http2_streams: None,
        tls: Some(TlsSession { protocol: "TLSv1.3", cipher: None, key_bits: None, resumed: false, curve: None, faults: Default::default() }),
    };
    let ctx = TestCtx {
        ssl: true,
        backend: Some(backend),
        facts: vec![
            (Fact::BackendSni, Sample::Str(Cow::Owned(b"b.test".to_vec()))),
            (Fact::CrtName, Sample::Str(Cow::Owned(b"@example/example.com.pem".to_vec()))),
        ],
        ..TestCtx::default()
    };
    assert_eq!(text(run("ssl_bc_sni", &ctx, &[])).as_deref(), Some("b.test"));
    assert_eq!(text(run("ssl_fc_crtname", &ctx, &[])).as_deref(), Some("@example/example.com.pem"));
    assert!(run("ssl_bc_sni", &TestCtx::default(), &[]).is_none());
    // A plain backend has no SNI to report.
    let plain = TestCtx { backend: Some(BackConn { tls: None, ..backend_of(&ctx) }), ..TestCtx::default() };
    assert!(run("ssl_bc_sni", &plain, &[]).is_none());
}

fn backend_of(ctx: &TestCtx) -> uniproxy_acl::ctx::BackConn {
    ctx.backend.expect("set above")
}

#[test]
fn the_client_errors_are_those_that_were_let_pass_and_absent_without_tls() {
    let good = TestCtx { ssl: true, ..TestCtx::default() };
    let faults = uniproxy_acl::ctx::CertFaults { leaf: 23, ca: 19, ca_depth: 2, last: 10 };
    let session = uniproxy_acl::ctx::TlsSession { protocol: "TLSv1.3", cipher: None, key_bits: None, resumed: false, curve: None, faults };
    let faulty = TestCtx { ssl: true, tls_session: Some(session), ..TestCtx::default() };
    for (name, code) in [("ssl_c_err", 23), ("ssl_c_ca_err", 19), ("ssl_c_ca_err_depth", 2), ("ssl_c_verify", 10)] {
        assert_eq!(int(run(name, &good, &[])), Some(0), "{name}");
        assert_eq!(int(run(name, &faulty, &[])), Some(code), "{name}");
        assert!(run(name, &TestCtx::default(), &[]).is_none(), "{name}");
    }
}

/// `tune.ssl.keylog`: the two that HAProxy has as bytes, and the secrets of TLS 1.3 in hexadecimal.
#[test]
fn the_keys_of_a_session_have_a_value_only_when_they_are_kept() {
    use uniproxy_acl::fact::TlsKey;
    let key = |fact, bytes: &'static [u8]| (fact, Sample::Bin(Cow::Borrowed(bytes)));
    let facts = vec![
        key(Fact::ClientKey(TlsKey::Random), b"\x01\xff"),
        key(Fact::ClientKey(TlsKey::Master), b"\x02"),
        key(Fact::ClientKey(TlsKey::ClientTraffic0), b"\x03\xab"),
        key(Fact::ServerKey(TlsKey::Exporter), b"\x04"),
    ];
    let kept = TestCtx { ssl: true, facts, ..TestCtx::default() };
    let bytes = |name: &str| match run(name, &kept, &[]) {
        Some(Sample::Bin(b)) => Some(b.into_owned()),
        other => panic!("{name}: {other:?}"),
    };
    assert_eq!((bytes("ssl_fc_client_random"), bytes("ssl_fc_session_key")), (Some(vec![1, 255]), Some(vec![2])));
    assert_eq!(text(run("ssl_fc_client_traffic_secret_0", &kept, &[])).as_deref(), Some("03ab"));
    assert_eq!(text(run("ssl_bc_exporter_secret", &kept, &[])).as_deref(), Some("04"));
    let none = TestCtx { ssl: true, ..TestCtx::default() };
    for side in ["fc", "bc"] {
        for name in ["client_random", "session_key", "client_early_traffic_secret", "client_handshake_traffic_secret", "server_handshake_traffic_secret", "client_traffic_secret_0", "server_traffic_secret_0", "exporter_secret"] {
            assert!(run(&format!("ssl_{side}_{name}"), &none, &[]).is_none(), "{side} {name}");
        }
    }
}
