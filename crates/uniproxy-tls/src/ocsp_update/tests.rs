//! The automatic update, against a responder made here on a socket of this machine: good, slow,
//! too long, wrong certificate, revoked, gone and back again.

use std::sync::Arc;
use std::time::Duration;

use super::*;
use crate::ocsp_responder::{Mode, responder};
use crate::ocsp_vectors::{Opts, Pki, Status, respond};
use crate::served::ServedCerts;

/// 2099-06-01 00:00 UTC: inside the windows the responses below use.
fn now0() -> i64 {
    uniproxy_time::unix_secs(2099, 6, 1, 0, 0, 0).unwrap()
}

fn window_good(pki: &Pki) -> Vec<u8> {
    respond(pki, &Opts { this: b"20990601000000Z", next: Some(b"20990701000000Z"), ..Opts::good() })
}

fn policy() -> OcspPolicy {
    OcspPolicy { update: true, timeout: Duration::from_secs(1), ..OcspPolicy::default() }
}

/// A served certificate whose leaf names `url`, and an updater over it.
fn setup(url: &str) -> (Pki, Arc<ServedCerts>, OcspUpdater) {
    let pki = Pki::new_with_url(url);
    let served = crate::served_for_tests(&pki);
    let updater = OcspUpdater::new(served.clone(), policy());
    (pki, served, updater)
}

/// One request, made when it is due: the first call plans it, the second makes it. Returns when
/// the request was made.
fn fetch(up: &mut OcspUpdater, now: i64) -> i64 {
    let wait = uniproxy_rt::block_on(up.step(now));
    if wait > 0 {
        uniproxy_rt::block_on(up.step(now + wait));
        return now + wait;
    }
    now
}

#[test]
fn a_good_answer_is_stapled_and_the_next_request_is_planned_from_its_expiry() {
    let (url, mode) = responder();
    let (pki, served, mut up) = setup(&url);
    // ECDSA signatures differ from one signing to the next: the body is kept to compare with.
    let body = window_good(&pki);
    *mode.lock().unwrap() = Mode::Answer(body.clone());
    let made_at = fetch(&mut up, now0());
    let rows = served.staples();
    assert_eq!(rows.len(), 1, "the response is stapled");
    assert_eq!(rows[0].response, body);
    let state = served.update_state("a.pem").unwrap();
    assert_eq!((state.status, state.successes, state.failures), (UpdateStatus::Successful, 1, 0));
    assert_eq!(state.last_update, Some(made_at), "the update time is the request's");
}

#[test]
fn a_slow_responder_fails_the_update_within_the_timeout_and_is_retried_later() {
    let (url, mode) = responder();
    let (pki, served, mut up) = setup(&url);
    *mode.lock().unwrap() = Mode::Slow(window_good(&pki));
    let started = std::time::Instant::now();
    fetch(&mut up, now0());
    assert!(started.elapsed() < Duration::from_secs(3), "the deadline is one for the whole exchange");
    assert!(served.staples().is_empty());
    let state = served.update_state("a.pem").unwrap();
    assert_eq!((state.status, state.failures), (UpdateStatus::HttpError, 1));
}

#[test]
fn an_answer_over_64_kib_is_an_error_and_nothing_is_stapled() {
    let (url, mode) = responder();
    let (_pki, served, mut up) = setup(&url);
    *mode.lock().unwrap() = Mode::Long;
    fetch(&mut up, now0());
    assert!(served.staples().is_empty());
    assert_eq!(served.update_state("a.pem").unwrap().status, UpdateStatus::HttpError);
}

#[test]
fn a_response_for_another_certificate_is_refused_and_nothing_is_stapled() {
    let (url, mode) = responder();
    let (_pki, served, mut up) = setup(&url);
    let other = Pki::new();
    *mode.lock().unwrap() = Mode::Answer(window_good(&other));
    fetch(&mut up, now0());
    assert!(served.staples().is_empty());
    assert_eq!(served.update_state("a.pem").unwrap().status, UpdateStatus::CheckFailure);
}

#[test]
fn a_revoked_answer_takes_the_old_good_staple_away() {
    let (url, mode) = responder();
    let (pki, served, mut up) = setup(&url);
    *mode.lock().unwrap() = Mode::Answer(window_good(&pki));
    fetch(&mut up, now0());
    assert_eq!(served.staples().len(), 1, "the good response is stapled first");

    let revoked = respond(&pki, &Opts { status: Status::Revoked, this: b"20990601000000Z", next: Some(b"20990701000000Z"), ..Opts::good() });
    *mode.lock().unwrap() = Mode::Answer(revoked);
    // Due one hour after the good answer (the maximum delay).
    fetch(&mut up, now0() + 3600 + 31);
    assert!(served.staples().is_empty(), "a revoked certificate is not stapled, and the old response is gone");
    assert_eq!(served.update_state("a.pem").unwrap().status, UpdateStatus::CheckFailure);
}

#[test]
fn a_responder_that_is_gone_and_then_back_again_is_retried_with_back_off() {
    let (url, mode) = responder();
    let (pki, served, mut up) = setup(&url);
    // Gone: the first request fails, and the second is planned after the first retry delay.
    fetch(&mut up, now0());
    let state = served.update_state("a.pem").unwrap();
    assert_eq!((state.status, state.failures, state.successes), (UpdateStatus::HttpError, 1, 0));
    let wait = uniproxy_rt::block_on(up.step(now0()));
    assert!((120..=150).contains(&wait), "a minute doubled, and spread: {wait}");

    *mode.lock().unwrap() = Mode::Answer(window_good(&pki));
    fetch(&mut up, now0() + wait + 1);
    assert_eq!(served.staples().len(), 1, "back again: the response is stapled");
    let state = served.update_state("a.pem").unwrap();
    assert_eq!((state.status, state.successes, state.failures), (UpdateStatus::Successful, 1, 1));
}

#[test]
fn the_planning_follows_ssl_ocsp_c() {
    let p = OcspPolicy::default();
    let now = 1_000_000;
    assert_eq!(next_after_success(&p, now, now + 100_000, false), now + 3600, "no response yet: the maximum");
    assert_eq!(next_after_success(&p, now, now + 100_000, true), now + 3600);
    assert_eq!(next_after_success(&p, now, now + 200, true), now + 300, "close to the expiry, but not sooner than the minimum");
    assert_eq!(next_after_success(&p, now, now + 200, false), now + 200 - 60, "a minute before the expiry");
    assert_eq!(next_after_failure(&p, now, 1), now + 120);
    assert_eq!(next_after_failure(&p, now, 2), now + 240);
    assert_eq!(next_after_failure(&p, now, 10), now + 3600, "never more than the maximum");

    let extreme = OcspPolicy { min_delay: i64::MAX, max_delay: i64::MAX, ..OcspPolicy::default() };
    assert_eq!(next_after_success(&extreme, now, now + 1000, false), now + 1000 - MARGIN);
    assert_eq!(next_after_success(&extreme, now, now + 1000, true), i64::MAX);
    assert_eq!(next_after_failure(&extreme, now, 1), now + 120);
}

#[test]
fn a_thousand_certificates_are_spread_over_the_jitter() {
    let spread: std::collections::BTreeSet<i64> = (0..1000).map(|i| jitter(&format!("cert{i}.pem"))).collect();
    assert!(spread.len() >= 25, "{spread:?}");
    assert!(spread.iter().all(|s| (0..JITTER).contains(s)));
    assert_eq!(jitter("same.pem"), jitter("same.pem"));
}

#[test]
fn an_update_asked_for_at_once_is_made_then_and_only_once() {
    let (url, mode) = responder();
    let (pki, served, mut up) = setup(&url);
    *mode.lock().unwrap() = Mode::Answer(window_good(&pki));
    fetch(&mut up, now0());
    assert_eq!(served.ask_update("nope.pem"), Err("Unknown certificate! 'update ssl ocsp-response' expects an already known certificate file name.\n".to_string()));
    served.ask_update("a.pem").unwrap();
    let asked_at = now0() + 5;
    assert_eq!(uniproxy_rt::block_on(up.step(asked_at)), 0, "due at once");
    assert!(served.update_state("a.pem").unwrap().successes >= 2, "a second update was made");
    assert!(served.take_asked().is_empty(), "each ask is taken once");
}

/// `update: false` is about the updates that nobody asks for. One that is asked for is made, once.
#[test]
fn an_update_is_made_on_demand_also_when_none_are_made_by_themselves() {
    let (url, mode) = responder();
    let (pki, served, _) = setup(&url);
    let mut up = OcspUpdater::new(served.clone(), OcspPolicy { update: false, ..policy() });
    let body = window_good(&pki);
    served.set_staple("a.pem", &body, now0()).unwrap();
    *mode.lock().unwrap() = Mode::Answer(body);
    let step = |up: &mut OcspUpdater, now| uniproxy_rt::block_on(up.step(now));
    assert_eq!(step(&mut up, now0() + 7200), 60, "nothing is due");
    assert_eq!(served.update_state("a.pem"), None);
    served.ask_update("a.pem").unwrap();
    step(&mut up, now0() + 7201);
    let state = served.update_state("a.pem").expect("the update was made");
    assert_eq!((state.status, state.successes, state.last_update), (UpdateStatus::Successful, 1, Some(now0() + 7201)));
    // It is not planned again, nor tried again when it fails.
    assert_eq!(step(&mut up, now0() + 80_000), 60);
    *mode.lock().unwrap() = Mode::Gone;
    served.ask_update("a.pem").unwrap();
    step(&mut up, now0() + 80_001);
    assert_eq!(served.update_state("a.pem").unwrap().failures, 1);
    assert_eq!(step(&mut up, now0() + 90_000), 60);
    assert_eq!(served.update_state("a.pem").unwrap().failures, 1);
}

/// The chain of the file is the leaf alone; the issuer is given beside it.
fn served_with_issuer_beside(url: &str, issuer: bool, update: bool) -> (Pki, Arc<ServedCerts>) {
    let pki = Pki::new_with_url(url);
    let pem = |label: &str, der: &[u8]| {
        use base64::Engine;
        format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", base64::engine::general_purpose::STANDARD.encode(der))
    };
    let served = Arc::new(ServedCerts::default());
    let listener = served.listener();
    let issuer_pem = pem("CERTIFICATE", &pki.issuer);
    let staple = crate::Staple { response: None, issuer: issuer.then_some(issuer_pem.as_bytes()), update };
    let key = pem("PRIVATE KEY", &crate::ocsp_vectors::pkcs8_leaf(&pki));
    listener.add_with("a.pem", pem("CERTIFICATE", &pki.leaf).as_bytes(), key.as_bytes(), &[], staple, 0).unwrap();
    listener.publish();
    (pki, served)
}

#[test]
fn an_issuer_given_beside_the_chain_lets_the_response_be_asked_for_and_stapled() {
    let (url, mode) = responder();
    let (_, served) = served_with_issuer_beside(&url, false, false);
    assert!(served.ocsp_candidates().is_empty(), "without an issuer there is no CertID to ask for");
    let (pki, served) = served_with_issuer_beside(&url, true, false);
    let body = window_good(&pki);
    *mode.lock().unwrap() = Mode::Answer(body.clone());
    let mut up = OcspUpdater::new(served.clone(), policy());
    fetch(&mut up, now0());
    assert_eq!(served.staples()[0].response, body);
}

#[test]
fn with_the_process_switch_off_only_a_certificate_that_asks_is_updated() {
    let (url, mode) = responder();
    let off = OcspPolicy { update: false, ..policy() };
    let (pki, served) = served_with_issuer_beside(&url, true, false);
    assert!(!served.wants_ocsp_update());
    *mode.lock().unwrap() = Mode::Answer(window_good(&pki));
    let mut up = OcspUpdater::new(served.clone(), off.clone());
    fetch(&mut up, now0());
    assert!(served.staples().is_empty() && served.update_state("a.pem").is_none(), "no request was made");

    let (pki, served) = served_with_issuer_beside(&url, true, true);
    assert!(served.wants_ocsp_update());
    *mode.lock().unwrap() = Mode::Answer(window_good(&pki));
    let mut up = OcspUpdater::new(served.clone(), off);
    fetch(&mut up, now0());
    assert_eq!(served.staples().len(), 1);
}

#[test]
fn a_certificate_put_in_the_place_of_another_keeps_the_issuer_and_the_wish_for_updates() {
    let (url, mode) = responder();
    let (pki, served) = served_with_issuer_beside(&url, true, true);
    let pem = |label: &str, der: &[u8]| {
        use base64::Engine;
        format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", base64::engine::general_purpose::STANDARD.encode(der))
    };
    let payload = pem("CERTIFICATE", &pki.leaf) + &pem("PRIVATE KEY", &crate::ocsp_vectors::pkcs8_leaf(&pki));
    served.set("a.pem", &payload).unwrap();
    served.commit("a.pem").unwrap();
    assert!(served.wants_ocsp_update());
    *mode.lock().unwrap() = Mode::Answer(window_good(&pki));
    let mut up = OcspUpdater::new(served.clone(), OcspPolicy { update: false, ..policy() });
    fetch(&mut up, now0());
    assert_eq!(served.staples().len(), 1);
}
