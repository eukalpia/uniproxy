//! The ways of certificates that are made here.

use rcgen::{BasicConstraints, CertificateParams, CertificateRevocationListParams, DnType, IsCa, Issuer, KeyIdMethod, KeyPair, RevokedCertParams, SerialNumber};

use super::*;
use crate::server::{ClientAuthPem, client_verifier};

/// A certificate that can sign others.
struct Made {
    params: CertificateParams,
    key: KeyPair,
    der: Vec<u8>,
}

fn params(name: &str, is_ca: bool) -> CertificateParams {
    let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
    p.distinguished_name = rcgen::DistinguishedName::new();
    p.distinguished_name.push(DnType::CommonName, name);
    if is_ca {
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    }
    p
}

/// `by`: who signs it. `None`: itself.
fn made(name: &str, is_ca: bool, by: Option<&Made>) -> Made {
    with_key(name, is_ca, by, KeyPair::generate().unwrap())
}

fn with_key(name: &str, is_ca: bool, by: Option<&Made>, key: KeyPair) -> Made {
    let params = params(name, is_ca);
    let cert = match by {
        Some(ca) => params.clone().signed_by(&key, &Issuer::new(ca.params.clone(), &ca.key)),
        None => params.clone().self_signed(&key),
    };
    Made { params, key, der: cert.unwrap().der().to_vec() }
}

fn copy(key: &KeyPair) -> KeyPair {
    KeyPair::from_pem(&key.serialize_pem()).unwrap()
}

fn pem(label: &str, der: &[u8]) -> String {
    use base64::Engine;
    format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", base64::engine::general_purpose::STANDARD.encode(der))
}

fn checks(trusted: &[&Made], lists: Option<&str>) -> Arc<Checks> {
    checks_that_ignore(trusted, lists, Default::default())
}

fn checks_that_ignore(trusted: &[&Made], lists: Option<&str>, ignored: crate::faults::Ignored) -> Arc<Checks> {
    let ca_pem: String = trusted.iter().map(|ca| pem("CERTIFICATE", &ca.der)).collect();
    let auth = ClientAuthPem { ca_pem: ca_pem.as_bytes(), required: true, crl_pem: lists.map(str::as_bytes), verify_pem: None, ignored };
    client_verifier(Arc::new(rustls::crypto::ring::default_provider()), &auth, true).unwrap().1
}

fn sent(checks: &Arc<Checks>, certs: &[&Made]) -> ClientChain {
    let certs: Vec<CertificateDer<'_>> = certs.iter().map(|m| CertificateDer::from(&m.der[..])).collect();
    ClientChain::new(&certs, checks.clone(), UnixTime::now())
}

fn joined(certs: &[&Made]) -> Vec<u8> {
    certs.iter().flat_map(|m| m.der.clone()).collect()
}

/// The name as it stands in a certificate.
fn name(of: &Made) -> Vec<u8> {
    der::cert(&of.der).unwrap().subject.to_vec()
}

#[test]
fn the_way_leads_through_what_was_sent_to_the_trusted_root() {
    let root = made("root", true, None);
    let mid = made("mid", true, Some(&root));
    let leaf = made("leaf", false, Some(&mid));
    let checks = checks(&[&made("other", true, None), &root], None);
    let chain = sent(&checks, &[&leaf, &mid]);
    assert_eq!((chain.der(), chain.root()), (Some(&joined(&[&leaf, &mid])[..]), Some(&name(&root)[..])));
    // A root that is sent as well is the trusted one.
    let chain = sent(&checks, &[&leaf, &root, &mid]);
    assert_eq!((chain.der(), chain.root()), (Some(&joined(&[&leaf, &mid, &root])[..]), Some(&name(&root)[..])));
}

#[test]
fn what_is_sent_beside_the_way_is_not_told() {
    let root = made("root", true, None);
    let mid = made("mid", true, Some(&root));
    let leaf = made("leaf", false, Some(&mid));
    let (admin, unknown) = (made("admin", true, None), made("nobody", true, None));
    // The names of the ones on the way, with other names above them.
    let strangers = [made("mid", true, Some(&unknown)), made("leaf", true, Some(&unknown)), made("mid", true, None), made("root", true, Some(&unknown))];
    let checks = checks(&[&admin, &root], None);
    for stranger in &strangers {
        for certs in [[&leaf, stranger, &mid, &admin], [&leaf, &mid, &admin, stranger]] {
            let chain = sent(&checks, &certs);
            assert_eq!((chain.der(), chain.root()), (Some(&joined(&[&leaf, &mid])[..]), Some(&name(&root)[..])));
        }
    }
}

/// Another trusted CA has given the key of `mid` a certificate, but not one of a CA: nothing below it is its.
#[test]
fn a_certificate_that_may_not_sign_is_on_no_way() {
    let (root, admin) = (made("root", true, None), made("admin", true, None));
    let mid = made("mid", true, Some(&root));
    let not_a_ca = with_key("mid", false, Some(&admin), copy(&mid.key));
    let leaf = made("leaf", false, Some(&mid));
    let chain = sent(&checks(&[&admin, &root], None), &[&leaf, &not_a_ca, &mid]);
    assert_eq!((chain.der(), chain.root()), (Some(&joined(&[&leaf, &mid])[..]), Some(&name(&root)[..])));
}

/// A file with the whole chain of a CA: the verifier stops at the lowest one, and the root is above it.
#[test]
fn the_root_is_the_highest_of_the_trusted_ones() {
    let root = made("root", true, None);
    let mid = made("mid", true, Some(&root));
    let leaf = made("leaf", false, Some(&mid));
    for trusted in [[&mid, &root], [&root, &mid]] {
        let chain = sent(&checks(&trusted, None), &[&leaf]);
        assert_eq!((chain.der(), chain.root()), (Some(&leaf.der[..]), Some(&name(&root)[..])));
    }
    let chain = sent(&checks(&[&mid], None), &[&leaf]);
    assert_eq!(chain.root(), Some(&name(&mid)[..]), "nobody above it is trusted");
}

#[test]
fn without_a_way_nothing_is_told() {
    let (root, mine) = (made("root", true, None), made("root", true, None));
    let leaf = made("leaf", false, Some(&mine));
    let checks = checks(&[&root], None);
    for certs in [&[&leaf][..], &[&leaf, &mine], &[]] {
        let chain = sent(&checks, certs);
        assert_eq!((chain.der(), chain.root()), (None, None));
    }
}

/// Whatever a listener lets pass (`ignore_errors`), only what is verified is told.
#[test]
fn a_certificate_that_is_let_pass_with_an_error_has_no_way() {
    use crate::faults::{CertErrors, Ignored};
    let root = made("root", true, None);
    let mut expired = params("expired", false);
    (expired.not_before, expired.not_after) = (rcgen::date_time_ymd(2020, 1, 1), rcgen::date_time_ymd(2021, 1, 1));
    let key = KeyPair::generate().unwrap();
    let der = expired.clone().signed_by(&key, &Issuer::new(root.params.clone(), &root.key)).unwrap().der().to_vec();
    let (expired, stranger, good) = (Made { params: expired, key, der }, made("root", true, None), made("good", false, Some(&root)));
    let checks = checks_that_ignore(&[&root], None, Ignored { leaf: CertErrors::ALL, ca: CertErrors::ALL });
    for certs in [&[&expired][..], &[&expired, &root], &[&stranger]] {
        let chain = sent(&checks, certs);
        assert_eq!((chain.der(), chain.root()), (None, None));
    }
    assert_eq!(sent(&checks, &[&good]).root(), Some(&name(&root)[..]));
}

/// The certificate that is revoked is on no way, though another one with the same name and key is.
#[test]
fn a_way_through_a_revoked_certificate_is_not_taken() {
    let (root, admin) = (made("root", true, None), made("admin", true, None));
    let mid = made("mid", true, Some(&root));
    let revoked = with_key("mid", true, Some(&admin), copy(&mid.key));
    let leaf = made("leaf", false, Some(&mid));
    let serial = SerialNumber::from_slice(der::cert(&revoked.der).unwrap().serial);
    let list = |by: &Made, serials: Vec<SerialNumber>| {
        let now = time::OffsetDateTime::now_utc();
        let revoked_certs = serials
            .into_iter()
            .map(|serial_number| RevokedCertParams { serial_number, revocation_time: now, reason_code: None, invalidity_date: None })
            .collect();
        let params = CertificateRevocationListParams {
            this_update: now - time::Duration::days(1),
            next_update: now + time::Duration::days(1),
            crl_number: SerialNumber::from(1u64),
            issuing_distribution_point: None,
            revoked_certs,
            key_identifier_method: KeyIdMethod::Sha256,
        };
        params.signed_by(&Issuer::new(by.params.clone(), &by.key)).unwrap().pem().unwrap()
    };
    let lists = [list(&root, vec![]), list(&admin, vec![serial]), list(&mid, vec![])].concat();
    let checks = checks(&[&admin, &root], Some(&lists));
    let chain = sent(&checks, &[&leaf, &revoked, &mid]);
    assert_eq!((chain.der(), chain.root()), (Some(&joined(&[&leaf, &mid])[..]), Some(&name(&root)[..])));
}
