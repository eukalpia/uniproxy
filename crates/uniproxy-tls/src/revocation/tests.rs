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
        // The client has sent the right one.
        let sent = [&pki.leaf[..], &other.issuer, &pki.issuer].concat();
        assert_eq!(known.of(&pki.leaf, Some(&sent)).await.standing, Standing::Good);
        assert_eq!(known.of(b"no certificate", None).await, Checked::unknown(INVALID));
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
