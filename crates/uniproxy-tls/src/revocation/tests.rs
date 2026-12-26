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

/// A root, an intermediate that it has signed, and a leaf of that one which names `url`.
struct Three {
    root: Vec<u8>,
    inter: Vec<u8>,
    pki: Pki,
}

fn named(name: &str, is_ca: bool) -> rcgen::CertificateParams {
    let mut p = rcgen::CertificateParams::new(vec![name.into()]).unwrap();
    p.distinguished_name.push(rcgen::DnType::CommonName, name);
    if is_ca {
        p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    }
    p
}

fn three(url: &str) -> Three {
    use crate::ocsp_der::{OID, SEQUENCE, tlv};
    use rcgen::{CustomExtension, Issuer, KeyPair};

    let root_key = KeyPair::generate().unwrap();
    let root_p = named("root.test", true);
    let root_issuer = Issuer::new(root_p.clone(), &root_key);
    let root = root_p.self_signed(&root_key).unwrap();

    let inter_key = KeyPair::generate().unwrap();
    let inter_p = named("inter.test", true);
    let inter_issuer = Issuer::new(inter_p.clone(), &inter_key);
    let inter = inter_p.signed_by(&inter_key, &root_issuer).unwrap();

    let leaf_key = KeyPair::generate().unwrap();
    let mut leaf_p = named("leaf.test", false);
    let method = tlv(OID, &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01]);
    let location = tlv(0x86, url.as_bytes());
    let desc = tlv(SEQUENCE, &[method, location].concat());
    leaf_p.custom_extensions.push(CustomExtension::from_oid_content(&[1, 3, 6, 1, 5, 5, 7, 1, 1], tlv(SEQUENCE, &desc)));
    let leaf = leaf_p.signed_by(&leaf_key, &inter_issuer).unwrap();
    // Its answers are those of `inter` for `leaf`.
    let pki = Pki::from_parts(inter.der().to_vec(), inter_key.serialize_der(), leaf.der().to_vec(), leaf_key.serialize_der());
    Three { root: root.der().to_vec(), inter: inter.der().to_vec(), pki }
}

/// `n` certificates of the name `name` that sign themselves.
fn strangers(name: &str, n: usize) -> Vec<u8> {
    (0..n).flat_map(|_| named(name, true).self_signed(&rcgen::KeyPair::generate().unwrap()).unwrap().der().to_vec()).collect()
}

/// The handshake finds the issuer among all that the client sends, wherever it stands, and so does this.
#[test]
fn an_issuer_that_the_client_sends_is_found_wherever_it_stands() {
    let (url, mode) = responder();
    let Three { root, inter, pki } = three(&url);
    *mode.lock().unwrap() = Mode::Answer(respond(&pki, &current(Status::Revoked)));
    let not_even_a_certificate = b"\x30\x03\x02\x01\x01".to_vec();
    for before in [vec![], strangers("other.test", 40), strangers("inter.test", 40), not_even_a_certificate] {
        let known = knowing(&root);
        let chain = [&pki.leaf[..], &before, &inter].concat();
        let leaf = pki.leaf.clone();
        let checked = uniproxy_rt::block_on(async move { known.of(&leaf, Some(&chain)).await });
        assert_eq!(checked, Checked { standing: Standing::Revoked, reason: 0 }, "{} bytes before it", before.len());
    }
    // One that no known one has signed is no issuer.
    let known = knowing(&three(&url).root);
    let chain = [&pki.leaf[..], &inter].concat();
    let leaf = pki.leaf.clone();
    assert_eq!(uniproxy_rt::block_on(async move { known.of(&leaf, Some(&chain)).await }), Checked::unknown(NO_ISSUER));
}

/// What the client sends goes from the handshake to here in one piece. The verifier passes over what it cannot read,
/// and that hides nothing of what comes after it.
#[test]
fn what_is_no_certificate_does_not_hide_the_issuer() {
    use rustls::pki_types::CertificateDer;
    let (url, mode) = responder();
    let Three { root, inter, pki } = three(&url);
    *mode.lock().unwrap() = Mode::Answer(respond(&pki, &current(Status::Revoked)));
    for junk in [&b""[..], b"junk", b"\x30\x82\xff\xff", b"\x30\x01\x00\x00"] {
        let chain = crate::engine::joined(&[&pki.leaf[..], junk, &inter].map(CertificateDer::from));
        assert_eq!(chain, [&pki.leaf[..], &inter].concat());
        let (known, leaf) = (knowing(&root), pki.leaf.clone());
        let checked = uniproxy_rt::block_on(async move { known.of(&leaf, Some(&chain)).await });
        assert_eq!(checked.standing, Standing::Revoked);
    }
}

/// The answer is about the certificate: what the client sends beside it makes no new question.
#[test]
fn one_certificate_is_one_question_whatever_comes_with_it() {
    let (url, mode) = responder();
    let Three { root, inter, pki } = three(&url);
    *mode.lock().unwrap() = Mode::Answer(respond(&pki, &current(Status::Good)));
    let known = knowing(&root);
    uniproxy_rt::block_on(async move {
        assert_eq!(known.of(&pki.leaf, Some(&[&pki.leaf[..], &inter].concat())).await.standing, Standing::Good);
        *mode.lock().unwrap() = Mode::Gone;
        for n in 1..4 {
            let chain = [&pki.leaf[..], &strangers("other.test", n), &inter].concat();
            assert_eq!(known.of(&pki.leaf, Some(&chain)).await.standing, Standing::Good);
        }
        let another = three(&url);
        let chain = [&another.pki.leaf[..], &another.inter].concat();
        assert_ne!(known.of(&another.pki.leaf, Some(&chain)).await.standing, Standing::Good);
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
