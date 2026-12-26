//! The standing of clients' certificates, as a responder made here gives it.

use super::*;
use crate::ocsp_responder::{Mode, responder};
use crate::ocsp_vectors::{Opts, Pki, Status, respond};

fn policy() -> OcspPolicy {
    OcspPolicy { timeout: Duration::from_secs(1), ..OcspPolicy::default() }
}

/// An answer that is current now and for years.
fn current(status: Status) -> Opts {
    Opts { status, this: b"20260501000000Z", next: Some(b"20990701000000Z"), ..Opts::good() }
}

fn knowing(issuer: &[u8]) -> Revocations {
    let issuer = issuer.to_vec();
    Revocations::start(policy(), move || vec![issuer.clone()]).unwrap()
}

/// The standing of the leaf of `pki`, whose issuer is configured.
fn standing(pki: &Pki) -> Checked {
    let known = knowing(&pki.issuer);
    let leaf = pki.leaf.clone();
    uniproxy_rt::block_on(async move { known.of(&leaf, None).await })
}

#[test]
fn the_responder_says_whether_the_certificate_is_good_revoked_or_unknown() {
    let (url, mode) = responder();
    let pki = Pki::new_with_url(&url);
    for (status, standing_is, reason) in [(Status::Good, Standing::Good, 0), (Status::Revoked, Standing::Revoked, 0), (Status::Unknown, Standing::Unknown, 2)] {
        *mode.lock().unwrap() = Mode::Answer(respond(&pki, &current(status)));
        assert_eq!(standing(&pki), Checked { standing: standing_is, reason }, "{status:?}");
    }
}

#[test]
fn an_answer_that_cannot_be_believed_makes_no_certificate_good() {
    let (url, mode) = responder();
    let pki = Pki::new_with_url(&url);
    let old = Opts { next: Some(b"20260601000000Z"), ..current(Status::Good) };
    let early = Opts { this: b"20980601000000Z", ..current(Status::Good) };
    let rogue = Opts { signer: "rogue", certs: vec![pki.signer("rogue").0.to_vec()], ..current(Status::Good) };
    let endless = Opts { next: None, ..current(Status::Good) };
    for (opts, reason) in [(old, EXPIRED), (early, NOT_YET_VALID), (rogue, SIGNATURE), (endless, INVALID)] {
        *mode.lock().unwrap() = Mode::Answer(respond(&pki, &opts));
        assert_eq!(standing(&pki), Checked::unknown(reason));
    }
    *mode.lock().unwrap() = Mode::Answer(b"no answer of OCSP".to_vec());
    assert_eq!(standing(&pki), Checked::unknown(INVALID));
    let other = Pki::new_with_url(&url);
    *mode.lock().unwrap() = Mode::Answer(respond(&other, &current(Status::Good)));
    assert_eq!(standing(&pki).standing, Standing::Unknown, "about a certificate of somebody else");
}

#[test]
fn a_certificate_stays_revoked_when_the_answer_is_out_of_date() {
    let (url, mode) = responder();
    let pki = Pki::new_with_url(&url);
    *mode.lock().unwrap() = Mode::Answer(respond(&pki, &Opts { next: Some(b"20260601000000Z"), ..current(Status::Revoked) }));
    assert_eq!(standing(&pki), Checked { standing: Standing::Revoked, reason: EXPIRED });
}

#[test]
fn a_responder_that_is_slow_or_gone_leaves_the_certificate_unknown() {
    let (url, mode) = responder();
    let pki = Pki::new_with_url(&url);
    assert_eq!(standing(&pki), Checked::unknown(NO_ANSWER));
    *mode.lock().unwrap() = Mode::Slow(respond(&pki, &current(Status::Good)));
    assert_eq!(standing(&pki), Checked::unknown(TIMEOUT));
}

#[test]
fn nobody_is_asked_about_a_certificate_whose_issuer_did_not_sign_it() {
    let (url, mode) = responder();
    let (pki, other) = (Pki::new_with_url(&url), Pki::new_with_url(&url));
    *mode.lock().unwrap() = Mode::Answer(respond(&pki, &current(Status::Good)));
    let known = knowing(&other.issuer);
    uniproxy_rt::block_on(async move {
        // Of the same name, but with another key.
        assert_eq!(known.of(&pki.leaf, None).await, Checked::unknown(NO_ISSUER));
        assert_eq!(known.of(&pki.leaf, Some(&[&pki.leaf[..], &other.issuer].concat())).await, Checked::unknown(NO_ISSUER));
        assert_eq!(known.of(&pki.leaf, Some(b"\x30\x03not")).await, Checked::unknown(NO_ISSUER));
        // An untrusted CA sent by the client must not trigger an OCSP lookup or be accepted.
        let sent = [&pki.leaf[..], &other.issuer, &pki.issuer].concat();
        assert_eq!(known.of(&pki.leaf, Some(&sent)).await, Checked::unknown(NO_ISSUER));
        assert_eq!(known.of(b"no certificate", None).await, Checked::unknown(INVALID));
    });
}

#[test]
fn a_client_sent_intermediate_is_trusted_only_when_it_chains_to_a_known_issuer() {
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
    use crate::ocsp_der::{OID, SEQUENCE, tlv};

    let (url, mode) = responder();
    let root_key = KeyPair::generate().unwrap();
    let mut root_p = CertificateParams::new(vec!["root.test".into()]).unwrap();
    root_p.distinguished_name.push(DnType::CommonName, "root.test");
    root_p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let root_issuer = Issuer::new(root_p.clone(), &root_key);
    let root = root_p.self_signed(&root_key).unwrap();

    let inter_key = KeyPair::generate().unwrap();
    let mut inter_p = CertificateParams::new(vec!["inter.test".into()]).unwrap();
    inter_p.distinguished_name.push(DnType::CommonName, "inter.test");
    inter_p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let inter_issuer = Issuer::new(inter_p.clone(), &inter_key);
    let inter = inter_p.signed_by(&inter_key, &root_issuer).unwrap();

    let leaf_key = KeyPair::generate().unwrap();
    let mut leaf_p = CertificateParams::new(vec!["leaf.test".into()]).unwrap();
    leaf_p.distinguished_name.push(DnType::CommonName, "leaf.test");
    let method = tlv(OID, &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01]);
    let location = tlv(0x86, url.as_bytes());
    let desc = tlv(SEQUENCE, &[method, location].concat());
    leaf_p.custom_extensions.push(rcgen::CustomExtension::from_oid_content(&[1, 3, 6, 1, 5, 5, 7, 1, 1], tlv(SEQUENCE, &desc)));
    let leaf = leaf_p.signed_by(&leaf_key, &inter_issuer).unwrap();

    // Build a valid OCSP response signed by `inter` for `leaf`.
    let pki = Pki::from_parts(inter.der().to_vec(), inter_key.serialize_der(), leaf.der().to_vec(), leaf_key.serialize_der());
    *mode.lock().unwrap() = Mode::Answer(respond(&pki, &current(Status::Good)));

    let known = knowing(root.der());
    let leaf_der = leaf.der().to_vec();
    let chain = [leaf.der().as_ref(), inter.der().as_ref()].concat();
    uniproxy_rt::block_on(async move {
        assert_eq!(known.of(&leaf_der, Some(&chain)).await.standing, Standing::Good);
    });
}

#[test]
fn a_certificate_that_names_no_responder_is_inapplicable() {
    let mut pki = Pki::new();
    // (The one of the issuer has no such extension.)
    pki.leaf = pki.issuer.clone();
    assert_eq!(standing(&pki), Checked::INAPPLICABLE);
}

#[test]
fn an_answer_is_kept_and_the_responder_is_not_asked_again() {
    let (url, mode) = responder();
    let pki = Pki::new_with_url(&url);
    *mode.lock().unwrap() = Mode::Answer(respond(&pki, &current(Status::Good)));
    let known = knowing(&pki.issuer);
    uniproxy_rt::block_on(async move {
        assert_eq!(known.of(&pki.leaf, None).await.standing, Standing::Good);
        *mode.lock().unwrap() = Mode::Gone;
        assert_eq!(known.of(&pki.leaf, None).await.standing, Standing::Good);
    });
}
