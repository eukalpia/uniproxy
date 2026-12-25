use super::*;
use crate::ocsp_der::{GENERALIZED_TIME, Hash, tlv};
use crate::ocsp_vectors::{Opts, Pki, Status, respond};

fn now() -> i64 {
    der::time(GENERALIZED_TIME, b"20260601000000Z").unwrap()
}

fn check_opts(pki: &Pki, o: &Opts) -> Result<Good, Refusal> {
    check(&respond(pki, o), &pki.leaf, &pki.issuer, now())
}

#[test]
fn a_good_answer_from_the_issuer_is_stapled_and_expires_before_next_update() {
    let pki = Pki::new();
    let good = check_opts(&pki, &Opts::good()).unwrap();
    assert_eq!(good.next_update, der::time(GENERALIZED_TIME, b"20260701000000Z").unwrap());
    assert_eq!(good.expires(), good.next_update - SKEW);
}

#[test]
fn a_delegated_responder_signed_for_ocsp_is_accepted_by_name_and_by_key() {
    let pki = Pki::new();
    for by_name in [true, false] {
        let o = Opts { signer: "responder", by_name, certs: vec![pki.signer("responder").0.to_vec()], ..Opts::good() };
        assert!(check_opts(&pki, &o).is_ok(), "by_name {by_name}");
    }
}

#[test]
fn a_responder_without_the_ocsp_purpose_is_refused_even_when_the_issuer_signed_it() {
    let pki = Pki::new();
    let o = Opts { signer: "plain", certs: vec![pki.signer("plain").0.to_vec()], ..Opts::good() };
    assert_eq!(check_opts(&pki, &o), Err(Refusal::Responder));
}

#[test]
fn a_self_signed_responder_is_refused_though_it_has_the_purpose() {
    let pki = Pki::new();
    let o = Opts { signer: "rogue", certs: vec![pki.signer("rogue").0.to_vec()], ..Opts::good() };
    assert_eq!(check_opts(&pki, &o), Err(Refusal::Responder));
}

#[test]
fn a_response_signed_by_a_key_nobody_vouches_for_is_refused() {
    let pki = Pki::new();
    // The responder's certificate is not in the response: the issuer is not named as signer.
    let o = Opts { signer: "responder", ..Opts::good() };
    assert_eq!(check_opts(&pki, &o), Err(Refusal::Responder));
}

#[test]
fn an_answer_that_is_not_good_is_never_stapled() {
    let pki = Pki::new();
    for status in [Status::Revoked, Status::Unknown] {
        assert_eq!(check_opts(&pki, &Opts { status, ..Opts::good() }), Err(Refusal::NotGood), "{status:?}");
    }
}

#[test]
fn an_error_status_of_the_responder_is_refused_with_its_number() {
    let pki = Pki::new();
    for status in [1u8, 2, 3, 5, 6] {
        assert_eq!(check_opts(&pki, &Opts { response_status: status, ..Opts::good() }), Err(Refusal::Status(status)));
    }
}

#[test]
fn a_response_about_another_certificate_is_refused() {
    let pki = Pki::new();
    let issuer = der::cert(&pki.issuer).unwrap();
    let of_issuer = CertId::of(&issuer, &issuer, Hash::Sha1).encode();
    let o = Opts { cert_id: Some(of_issuer), ..Opts::good() };
    assert_eq!(check_opts(&pki, &o), Err(Refusal::WrongCertId));
    let sha256 = CertId::of(&der::cert(&pki.leaf).unwrap(), &der::cert(&pki.issuer).unwrap(), Hash::Sha256).encode();
    assert!(check_opts(&pki, &Opts { cert_id: Some(sha256), hash: Hash::Sha256, ..Opts::good() }).is_ok(), "SHA-256 CertIDs are read too");
}

#[test]
fn a_response_with_two_single_answers_is_refused() {
    let pki = Pki::new();
    assert_eq!(check_opts(&pki, &Opts { twice: true, ..Opts::good() }), Err(Refusal::Responses));
}

#[test]
fn a_response_without_next_update_is_refused() {
    let pki = Pki::new();
    assert_eq!(check_opts(&pki, &Opts { next: None, ..Opts::good() }), Err(Refusal::NoNextUpdate));
}

#[test]
fn the_times_are_checked_with_the_skew_of_five_minutes() {
    let pki = Pki::new();
    let good = respond(&pki, &Opts::good());
    let next = der::time(GENERALIZED_TIME, b"20260701000000Z").unwrap();
    assert!(check(&good, &pki.leaf, &pki.issuer, next - SKEW).is_ok(), "the last second");
    assert_eq!(check(&good, &pki.leaf, &pki.issuer, next - SKEW + 1), Err(Refusal::Expired));
    let later = Opts { this: b"20260602000000Z", ..Opts::good() };
    let answer = respond(&pki, &later);
    let this = der::time(GENERALIZED_TIME, b"20260602000000Z").unwrap();
    assert!(check(&answer, &pki.leaf, &pki.issuer, this - SKEW).is_ok(), "within the skew");
    assert_eq!(check(&answer, &pki.leaf, &pki.issuer, this - SKEW - 1), Err(Refusal::NotYetValid));
}

#[test]
fn a_next_update_before_this_update_is_malformed() {
    let pki = Pki::new();
    let o = Opts { this: b"20260702000000Z", next: Some(b"20260701000000Z"), ..Opts::good() };
    assert_eq!(check_opts(&pki, &o), Err(Refusal::Malformed));
}

#[test]
fn a_wrong_issuer_or_a_wrong_leaf_is_refused() {
    let pki = Pki::new();
    let other = Pki::new();
    let resp = respond(&pki, &Opts::good());
    assert!(check(&resp, &other.leaf, &pki.issuer, now()).is_err(), "a certificate of another PKI");
    assert!(check(&resp, &pki.leaf, &other.issuer, now()).is_err(), "an issuer of another PKI");
    assert!(check(&resp, &pki.issuer, &pki.issuer, now()).is_err(), "the issuer itself");
}

#[test]
fn bad_certificates_are_malformed_not_good() {
    let pki = Pki::new();
    let resp = respond(&pki, &Opts::good());
    assert_eq!(check(&resp, b"", &pki.issuer, now()), Err(Refusal::Malformed));
    assert_eq!(check(&resp, &pki.leaf, b"\x30\x03\x02\x01", now()), Err(Refusal::Malformed));
}

/// Every prefix of a good response is refused: it is cut, so it cannot be whole.
#[test]
fn every_truncation_of_a_good_response_is_refused() {
    let pki = Pki::new();
    let good = respond(&pki, &Opts::good());
    assert!(check(&good, &pki.leaf, &pki.issuer, now()).is_ok());
    for cut in 0..good.len() {
        assert!(check(&good[..cut], &pki.leaf, &pki.issuer, now()).is_err(), "cut at {cut} of {}", good.len());
    }
}

/// A response with any one byte changed is refused: the changed byte is in the signed part (refused
/// as a bad signature), in the structure (malformed), or in the signature itself.
#[test]
fn every_single_byte_change_of_a_good_response_is_refused() {
    let pki = Pki::new();
    let good = respond(&pki, &Opts::good());
    for i in 0..good.len() {
        for mask in [0x01u8, 0x80, 0xff] {
            let mut bad = good.clone();
            bad[i] ^= mask;
            let got = check(&bad, &pki.leaf, &pki.issuer, now());
            assert!(got.is_err(), "byte {i} xor {mask:#x} gave {got:?}");
        }
    }
}

/// Garbage of many lengths, with lengths that point past the end: never a panic, never good.
#[test]
fn garbage_is_refused_and_never_panics() {
    let pki = Pki::new();
    let mut seed = 0x9e37_79b9_u32;
    for len in 0..600usize {
        let mut junk = Vec::with_capacity(len);
        for _ in 0..len {
            seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            junk.push((seed >> 16) as u8);
        }
        assert!(check(&junk, &pki.leaf, &pki.issuer, now()).is_err(), "len {len}");
        let mut framed = vec![0x30, 0x82, (len >> 8) as u8, len as u8];
        framed.extend_from_slice(&junk);
        assert!(check(&framed, &pki.leaf, &pki.issuer, now()).is_err(), "framed len {len}");
    }
}

#[test]
fn a_status_element_that_is_not_enumerated_is_malformed() {
    let pki = Pki::new();
    let resp = respond(&pki, &Opts::good());
    // A response whose body is a bare INTEGER where responseStatus belongs.
    let bare = tlv(SEQUENCE, &tlv(der::INTEGER, &[0]));
    assert_eq!(check(&bare, &pki.leaf, &pki.issuer, now()), Err(Refusal::Malformed));
    assert!(check(&resp, &pki.leaf, &pki.issuer, now()).is_ok());
}


/// A response that is good from `this` to `next` (GeneralizedTime texts) for the leaf.
fn window(pki: &Pki, this: &'static [u8], next: &'static [u8]) -> Vec<u8> {
    respond(pki, &Opts { this, next: Some(next), ..Opts::good() })
}

#[test]
fn a_stapled_certificate_gives_its_response_until_it_expires() {
    use crate::sigalgs::Certs;
    let pki = Pki::new();
    // Valid in 2099 and in 2000: one is current for the real clock, the other is not.
    let current = window(&pki, b"20990101000000Z", b"20990201000000Z");
    let past = window(&pki, b"20000101000000Z", b"20000201000000Z");
    let at = |t: &[u8]| der::time(GENERALIZED_TIME, t).unwrap();

    let stapled = pki.certified(false).staple(&current, at(b"20990102000000Z")).unwrap();
    assert_eq!(stapled.key.ocsp.as_deref(), Some(&current[..]));
    let mut store = crate::cert::CertStore::new();
    store.insert(&stapled, &[]);
    let served = store.choose(Some("a.test"), &[rustls::SignatureScheme::ECDSA_NISTP256_SHA256]).unwrap();
    assert_eq!(served.ocsp.as_deref(), Some(&current[..]), "served with the response while it is current");

    let expired = pki.certified(false).staple(&past, at(b"20000102000000Z")).unwrap();
    let mut store = crate::cert::CertStore::new();
    store.insert(&expired, &[]);
    let served = store.choose(Some("a.test"), &[rustls::SignatureScheme::ECDSA_NISTP256_SHA256]).unwrap();
    assert!(served.ocsp.is_none(), "a response that has expired is not stapled any more");
    assert_eq!(served.cert.len(), 2, "the certificate is still served");
}

#[test]
fn a_response_that_is_not_for_the_certificate_or_has_no_issuer_is_not_stapled() {
    let pki = Pki::new();
    let good = window(&pki, b"20990101000000Z", b"20990201000000Z");
    let now = der::time(GENERALIZED_TIME, b"20990102000000Z").unwrap();
    assert!(pki.certified(true).staple(&good, now).is_err_and(|r| r == Refusal::NoIssuer));
    let wrong = respond(&pki, &Opts { this: b"20990101000000Z", next: Some(b"20990201000000Z"), signer: "rogue", certs: vec![pki.signer("rogue").0.to_vec()], ..Opts::good() });
    assert_eq!(pki.certified(false).staple(&wrong, now).err(), Some(Refusal::Responder));
    let revoked = respond(&pki, &Opts { status: Status::Revoked, this: b"20990101000000Z", next: Some(b"20990201000000Z"), ..Opts::good() });
    assert_eq!(pki.certified(false).staple(&revoked, now).err(), Some(Refusal::NotGood));
}

/// A certificate of the store with a staple that expired in 2000, and one that is current.
fn store_with(stapled: &crate::cert::Certified, name: Option<&str>) -> crate::cert::CertStore {
    let mut store = crate::cert::CertStore::new();
    if let Some(name) = name {
        store.name(stapled, name);
    }
    store.insert(stapled, &[]);
    store
}

#[test]
fn the_name_of_an_expired_staple_is_still_the_name_of_the_certificate() {
    let pki = Pki::new();
    let past = window(&pki, b"20000101000000Z", b"20000201000000Z");
    let stapled = pki.certified(false).staple(&past, der::time(GENERALIZED_TIME, b"20000102000000Z").unwrap()).unwrap();
    let store = store_with(&stapled, Some("site.pem"));
    let before = crate::keep::kept();
    crate::keep::set_keep(crate::keep::Keep { cert_name: true, ..before });
    let (key, name) = store.served(stapled.key.clone());
    crate::keep::set_keep(before);
    assert!(key.ocsp.is_none(), "expired: no staple");
    assert_eq!(name.as_deref(), Some("site.pem"), "the name of the certificate that was chosen");
}

#[test]
fn a_crt_list_line_and_a_store_certificate_reached_through_a_list_drop_an_expired_staple() {
    use crate::crt_list::{CrtList, LineCert};
    use crate::crt_line::Filter;
    use crate::cert::ReloadableCerts;
    use std::sync::Arc;
    let pki = Pki::new();
    let past = window(&pki, b"20000101000000Z", b"20000201000000Z");
    let at = der::time(GENERALIZED_TIME, b"20000102000000Z").unwrap();
    let schemes = [rustls::SignatureScheme::ECDSA_NISTP256_SHA256];

    // A line of the list: its certificate has the expired staple.
    let line = pki.certified(false).staple(&past, at).unwrap();
    let store = Arc::new(ReloadableCerts::new(crate::cert::CertStore::new()));
    let list = CrtList::from_lines(
        vec![LineCert { certified: line, file: Arc::from("line.pem"), filters: Vec::<Filter>::new(), client: crate::crt_list::ClientCert::Never, group: 0 }],
        store.clone(),
        false,
    );
    let (key, _) = list.key(0, Some("a.test"), &schemes).unwrap();
    assert!(key.ocsp.is_none(), "a crt-list line: no expired staple");

    // A certificate of the store, reached through the list (no line names it).
    let stored = pki.certified(false).staple(&past, at).unwrap();
    store.replace(store_with(&stored, None));
    let list = CrtList::from_lines(Vec::new(), store, false);
    let (key, _) = list.key(0, Some("a.test"), &schemes).unwrap();
    assert!(key.ocsp.is_none(), "a store certificate through a crt-list: no expired staple");
}

/// PEM of one DER block.
fn pem(label: &str, der: &[u8]) -> String {
    use base64::Engine;
    let body = base64::engine::general_purpose::STANDARD.encode(der);
    let lines: Vec<&str> = body.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).unwrap()).collect();
    format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", lines.join("\n"))
}

/// A served certificate file `a.pem` with its chain and key, in a store of the process.
fn served_leaf(pki: &Pki) -> (std::sync::Arc<crate::served::ServedCerts>, crate::served::ListenerCerts) {
    let served = std::sync::Arc::new(crate::served::ServedCerts::default());
    let listener = served.listener();
    let (_, key) = pki.signer("leaf");
    let chain = format!("{}{}", pem("CERTIFICATE", &pki.leaf), pem("CERTIFICATE", &pki.issuer));
    listener.add("a.pem", chain.as_bytes(), pem("PRIVATE KEY", key).as_bytes(), &[]).unwrap();
    listener.publish();
    (served, listener)
}

#[test]
fn a_response_set_at_run_time_is_served_to_new_handshakes_and_listed() {
    use crate::sigalgs::Certs;
    let pki = Pki::new();
    let (served, listener) = served_leaf(&pki);
    let schemes = [rustls::SignatureScheme::ECDSA_NISTP256_SHA256];
    assert!(listener.resolver().choose(Some("a.test"), &schemes).unwrap().ocsp.is_none(), "no staple yet");
    assert!(served.staples().is_empty());

    let good = window(&pki, b"20990101000000Z", b"20990201000000Z");
    let now = der::time(GENERALIZED_TIME, b"20990102000000Z").unwrap();
    assert_eq!(served.set_staple_by_id(&good, now), Ok("OCSP Response updated!\n".to_string()));
    let key = listener.resolver().choose(Some("a.test"), &schemes).unwrap();
    assert_eq!(key.ocsp.as_deref(), Some(&good[..]), "the new handshakes get the response");
    let rows = served.staples();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].path, "a.pem");
    assert_eq!(rows[0].response, good);
    assert_eq!(rows[0].next_update, der::time(GENERALIZED_TIME, b"20990201000000Z").unwrap());
}

#[test]
fn a_response_for_no_certificate_of_the_store_changes_nothing() {
    let pki = Pki::new();
    let other = Pki::new();
    let (served, _listener) = served_leaf(&pki);
    let now = der::time(GENERALIZED_TIME, b"20990102000000Z").unwrap();
    let foreign = window(&other, b"20990101000000Z", b"20990201000000Z");
    assert!(served.set_staple_by_id(&foreign, now).is_err());
    assert!(served.staples().is_empty(), "nothing is stapled");
    let garbage = [1u8, 2, 3];
    assert!(served.set_staple_by_id(&garbage, now).is_err());
    assert!(served.set_staple("a.pem", &garbage, now).is_err());
    assert!(served.set_staple("nope.pem", &window(&pki, b"20990101000000Z", b"20990201000000Z"), now).is_err());
}
